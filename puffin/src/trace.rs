//! This module define the execution [`Trace`]s.
//!
//! Each [`Trace`]s consist of several [`Step`]s, of which each has either an [`OutputAction`] or
//! [`InputAction`]. This is a declarative way of modeling communication between [`Agent`]s. The
//! [`TraceContext`] holds data, also known as [`Knowledge`], which is created by [`Agent`]s
//! during the concrete execution of the Trace. It also holds the [`Agent`]s with the references to
//! concrete PUT.
//!
//! ### Serializability of Traces
//!
//! Each trace is serializable to JSON or even binary data. This helps at reproducing discovered
//! security vulnerabilities during fuzzing. If a trace triggers a security vulnerability we can
//! store it on disk and replay it when investigating the case.
//! As traces depend on concrete implementations as discussed in the next section we need to link
//! serialized data like strings or numerical IDs to functions implemented in Rust.

use core::fmt;
use std::any::TypeId;
use std::cmp::PartialEq;
use std::collections::HashMap;
use std::fmt::{Debug, Display};
use std::hash::Hash;
use std::marker::PhantomData;
use std::mem;
use std::result::Result;
use std::vec::IntoIter;

use comparable::Comparable;
use serde::{Deserialize, Serialize, Serializer};

use crate::agent::{Agent, AgentDescriptor, AgentName};
use crate::algebra::bitstrings::Payloads;
use crate::algebra::dynamic_function::TypeShape;
use crate::algebra::{remove_prefix, Matcher, Term, TermType};
use crate::claims::{Claim, GlobalClaimList, SecurityViolationPolicy};
use crate::differential::TraceDifference;
use crate::error::Error;
use crate::fuzzer::stats_stage::{
    ALL_EXEC, ALL_EXEC_AGENT_SUCCESS, ALL_EXEC_SUCCESS, ERROR_AGENT, ERROR_CODEC, ERROR_EXTRACTION,
    ERROR_FN, ERROR_IO, ERROR_PUT, ERROR_STREAM, ERROR_TERM, ERROR_TERMBUG,
};
use crate::fuzzer::utils::TracePath;
use crate::protocol::{EvaluatedTerm, ProtocolBehavior, ProtocolTypes};
use crate::put::PutDescriptor;
use crate::put_registry::PutRegistry;
use crate::stream::Stream;
use crate::trace::Action::Input;

#[derive(Debug, Deserialize, Serialize, Clone, Hash, Eq, PartialEq)]
pub struct Query<M> {
    pub source: Option<Source>,
    pub matcher: Option<M>,
    pub counter: u16, // in case an agent sends multiple messages of the same type
    /// When set, the query resolves to the CONCATENATION of *all* matching
    /// knowledges (by source/type/matcher, in insertion order) rather than the
    /// single `counter`-th one. The concatenation is generic: each match is
    /// encoded and the bytes are re-read into the queried type via
    /// `ProtocolBehavior::try_read_bytes`. This lets a protocol whose agent emits
    /// its output across several per-step drains recover the whole stream as one
    /// value (e.g. SSH's full server transcript), independent of how many drains
    /// there happen to be. `#[serde(default)]` keeps pre-existing traces (without
    /// the field) loadable — they deserialize to `false`.
    #[serde(default)]
    pub concatenate_all: bool,
}

impl<M: Matcher> fmt::Display for Query<M> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        if self.concatenate_all {
            // all the matches, like the `(agent, *)` of the `term!` macro
            write!(f, "({:?}, *)[{:?}]", self.source, self.matcher)
        } else {
            write!(
                f,
                "({:?}, {})[{:?}]",
                self.source, self.counter, self.matcher
            )
        }
    }
}

/// [Source] stores the origin of a knowledge, whether the agent name or
/// the label of the precomputation that produced it
#[derive(Debug, PartialEq, Eq, Clone, Hash, Deserialize, Serialize)]
pub enum Source {
    Agent(AgentName),
    Label(Option<String>),
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::Agent(x) => write!(f, "agent:{x}"),
            Self::Label(x) => write!(f, "label:{x:?}"),
        }
    }
}

/// [Knowledge] describes an atomic piece of knowledge inferred by the
/// [`crate::protocol::Extractable::extract_knowledge`] function
/// [Knowledge] is made of the data, the source of the output, the
/// TLS message type and the internal type.
#[derive(Debug)]
pub struct Knowledge<'a, PT: ProtocolTypes> {
    pub source: &'a Source,
    pub matcher: Option<PT::Matcher>,
    pub data: &'a dyn EvaluatedTerm<PT>,
}

/// [`RawKnowledge`] stores
#[derive(Debug)]
pub struct RawKnowledge<PT: ProtocolTypes> {
    pub source: Source,
    /// the step of the trace that produced this knowledge
    pub step: Option<StepNumber>,
    pub matcher: Option<PT::Matcher>,
    pub associated_term: Option<Term<PT>>,
    pub data: Box<dyn EvaluatedTerm<PT>>,
}

impl<PT: ProtocolTypes> fmt::Display for RawKnowledge<PT> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "({})/{:?}", self.source, self.matcher)
    }
}

impl<'a, PT: ProtocolTypes> IntoIterator for &'a RawKnowledge<PT> {
    type IntoIter = IntoIter<Knowledge<'a, PT>>;
    type Item = Knowledge<'a, PT>;

    fn into_iter(self) -> Self::IntoIter {
        let mut knowledges = vec![];
        let _ = self
            .data
            .extract_knowledge(&mut knowledges, self.matcher.clone(), &self.source);
        knowledges.into_iter()
    }
}

impl<PT: ProtocolTypes> Knowledge<'_, PT> {
    pub fn specificity(&self) -> u32 {
        self.matcher.specificity()
    }
}

impl<PT: ProtocolTypes> Knowledge<'_, PT> {
    pub fn debug_print<PB>(&self, ctx: &TraceContext<PB>, source: &Source)
    where
        PB: ProtocolBehavior<ProtocolTypes = PT>,
    {
        let data_type_id = self.data.type_id();
        log::debug!(
            "New knowledge {}: {}  (counter: {})",
            &self,
            remove_prefix(self.data.type_name()),
            ctx.number_matching_message_with_source(source.clone(), data_type_id, &self.matcher)
        );
        log::debug!("Knowledge data: {:?}", self.data);
    }
}

impl<PT: ProtocolTypes> fmt::Display for Knowledge<'_, PT> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "({})/{:?}", self.source, self.matcher)
    }
}

#[derive(Debug, Default)]
pub struct KnowledgeStore<PT: ProtocolTypes> {
    raw_knowledge: Vec<RawKnowledge<PT>>,
}

impl<PT: ProtocolTypes> KnowledgeStore<PT> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            raw_knowledge: vec![],
        }
    }

    /// Whether both stores hold the same knowledge in the same order: same source, step,
    /// matcher, data (compared by its `Debug` form) and associated term. Terms are compared
    /// with `Term`'s `PartialEq`, which ignores the `unique_id` of variables and of function
    /// symbols: cloning a term draws new ones, so the recipe stored with a precomputation's
    /// result differs in them on every execution, while it is the same term.
    #[must_use]
    pub fn same_knowledge(&self, other: &Self) -> bool {
        self.raw_knowledge.len() == other.raw_knowledge.len()
            && self
                .raw_knowledge
                .iter()
                .zip(&other.raw_knowledge)
                .all(|(a, b)| {
                    a.source == b.source
                        && a.step == b.step
                        && a.matcher == b.matcher
                        && a.associated_term == b.associated_term
                        && format!("{:?}", a.data) == format!("{:?}", b.data)
                })
    }

    pub fn add_raw_knowledge<T: EvaluatedTerm<PT> + 'static>(
        &mut self,
        data: T,
        step: Option<StepNumber>,
        source: Source,
        term: Option<Term<PT>>,
    ) {
        log::trace!("Adding raw knowledge for {:?}", &data);

        self.raw_knowledge.push(RawKnowledge {
            source,
            matcher: None,
            data: Box::new(data),
            associated_term: term,
            step,
        });
    }

    pub fn add_raw_boxed_knowledge(
        &mut self,
        data: Box<dyn EvaluatedTerm<PT>>,
        step: Option<StepNumber>,
        source: Source,
        term: Option<Term<PT>>,
    ) {
        log::trace!("Adding raw knowledge : {:?}", &data);

        self.raw_knowledge.push(RawKnowledge {
            source,
            matcher: None,
            data,
            associated_term: term,
            step,
        });
    }

    pub fn number_matching_message_with_source(
        &self,
        source: Source,
        type_id: TypeId,
        tls_message_type: &Option<PT::Matcher>,
    ) -> usize {
        self.raw_knowledge
            .iter()
            .filter(|raw| raw.source == source)
            .flatten()
            .filter(|knowledge| {
                knowledge.matcher == *tls_message_type && knowledge.data.type_id() == type_id
            })
            .count()
    }

    /// Count the number of sub-messages of type `type_id` in the output message.
    pub fn number_matching_message(
        &self,
        type_id: TypeId,
        tls_message_type: &Option<PT::Matcher>,
    ) -> usize {
        self.raw_knowledge
            .iter()
            .flatten()
            .filter(|knowledge| {
                knowledge.matcher == *tls_message_type && knowledge.data.type_id() == type_id
            })
            .count()
    }

    /// Returns the variable which matches best -> highest specificity
    /// If we want a variable with lower specificity, then we can just query less specific
    pub fn find_variable(
        &self,
        query_type_shape: TypeShape<PT>,
        query: &Query<PT::Matcher>,
    ) -> Option<&dyn EvaluatedTerm<PT>> {
        log::trace!(
            "Looking for variable {:?} with query_type_shape {:?} and query {:?}",
            self,
            query_type_shape,
            query
        );
        let query_type_id: TypeId = query_type_shape.into();

        let mut possibilities: Vec<Knowledge<PT>> = self
            .raw_knowledge
            .iter()
            .filter(|raw| query.source.is_none() || query.source.as_ref().unwrap() == &raw.source)
            .flatten()
            .filter(|knowledge| {
                query_type_id == knowledge.data.type_id()
                    && knowledge.matcher.matches(&query.matcher)
            })
            .collect();

        possibilities.sort_by_key(Knowledge::specificity);

        possibilities
            .get(query.counter as usize)
            .map(|possibility| possibility.data)
    }

    pub fn knowledges(&self) -> &Vec<RawKnowledge<PT>> {
        &self.raw_knowledge
    }

    pub fn compare(&self, other: &Self) -> Result<(), Vec<TraceDifference>> {
        let whitelist = PT::differential_fuzzing_whitelist();

        let mut differences: Vec<TraceDifference> = vec![];

        let mut first_store: Vec<Knowledge<'_, PT>> = self
            .knowledges()
            .iter()
            .flatten()
            .filter(|x| filter_knowledge(x, &whitelist))
            .collect();
        let mut second_store: Vec<Knowledge<'_, PT>> = other
            .knowledges()
            .iter()
            .flatten()
            .filter(|x| filter_knowledge(x, &whitelist))
            .collect();
        let first_store_count = first_store.len();
        let second_store_count = second_store.len();

        if first_store_count > second_store_count {
            second_store.extend((second_store_count..first_store_count).map(|_| Knowledge {
                source: &Source::Label(None),
                matcher: None,
                data: &(),
            }))
        } else {
            first_store.extend((first_store_count..second_store_count).map(|_| Knowledge {
                source: &Source::Label(None),
                matcher: None,
                data: &(),
            }))
        }

        log::trace!("Comparing knowledge stores");
        let _ = std::iter::zip(first_store, second_store)
            .enumerate()
            .for_each(|(idx, (x, y))| {
                log::trace!(
                    "{} (source:{}) | {} (source:{})",
                    x.data.type_name(),
                    x.source,
                    y.data.type_name(),
                    y.source
                );
                x.data
                    .find_differences(y.data, &mut differences, idx, x.source, y.source);
            });

        match differences.is_empty() {
            false => Err(differences),
            true => Ok(()),
        }
    }
}

/// Should a specific knowledge be kept
fn filter_knowledge<PT: ProtocolTypes>(
    knowledge: &Knowledge<PT>,
    whitelist: &Option<Vec<TypeId>>,
) -> bool {
    if whitelist.is_none() {
        return true;
    }

    if let Some(list) = whitelist {
        if !list.iter().any(|x| x == &knowledge.data.type_id()) {
            return false;
        }
    }

    true
}

#[derive(Debug)]
pub struct Spawner<PB: ProtocolBehavior> {
    registry: PutRegistry<PB>,
    descriptors: HashMap<AgentName, PutDescriptor>,
    default: PutDescriptor,
}

impl<PB: ProtocolBehavior> Spawner<PB> {
    pub fn new(registry: impl Into<PutRegistry<PB>>) -> Self {
        let registry = registry.into();
        Self {
            default: registry.default_put().clone(),
            registry,
            descriptors: Default::default(),
        }
    }

    /// Reseeds the RNG of every PUT, as a [`Runner`](crate::execution::Runner) does before each
    /// execution.
    pub fn determinism_reseed(&self) {
        self.registry.determinism_reseed_all_factories();
    }

    #[must_use]
    pub fn with_mapping(mut self, descriptors: &[(AgentName, PutDescriptor)]) -> Self {
        self.descriptors.extend(descriptors.iter().cloned());
        self
    }

    pub fn spawn(
        &self,
        claims: &GlobalClaimList<PB::Claim>,
        descriptor: &AgentDescriptor<<PB::ProtocolTypes as ProtocolTypes>::PUTConfig>,
    ) -> Result<Agent<PB>, Error> {
        let put_descriptor = self
            .descriptors
            .get(&descriptor.name)
            .cloned()
            .unwrap_or_else(|| self.default.clone());

        let factory = self
            .registry
            .find_by_id(&put_descriptor.factory)
            .ok_or_else(|| {
                Error::Agent(format!(
                    "unable to find PUT {} factory in binary",
                    &put_descriptor.factory
                ))
            })?;

        let put = factory.create(descriptor, claims, &put_descriptor.options)?;
        Ok(Agent::new(descriptor.clone(), put))
    }
}

impl<PB: ProtocolBehavior + PartialEq> PartialEq for Spawner<PB> {
    fn eq(&self, other: &Self) -> bool {
        self.registry == other.registry
            && self.descriptors == other.descriptors
            && self.default == other.default
    }
}

impl<PB: ProtocolBehavior> Clone for Spawner<PB> {
    fn clone(&self) -> Self {
        Self {
            registry: self.registry.clone(),
            descriptors: self.descriptors.clone(),
            default: self.default.clone(),
        }
    }
}

#[derive(Debug, PartialEq, Clone, Copy)]
pub struct ConfigTrace {
    pub with_bit_level: bool,
    pub with_reseed: bool,
    /// This is used in differential fuzzing
    pub check_security_violation: bool,
}
impl Default for ConfigTrace {
    fn default() -> Self {
        ConfigTrace {
            with_bit_level: true,
            with_reseed: true,
            check_security_violation: true,
        }
    }
}

/// The [`TraceContext`] represents the state of an execution.
///
/// The [`TraceContext`] contains a list of [`EvaluatedTerm`], which is known as the knowledge
/// of the attacker. [`EvaluatedTerm`] can contain data of various types like for example
/// client and server extensions, cipher suits or session ID It also holds the concrete
/// references to the [`Agent`]s and the underlying streams, which contain the messages
/// which have need exchanged and are not yet processed by an output step.
#[derive(Debug)]
pub struct TraceContext<PB: ProtocolBehavior> {
    /// The knowledge of the attacker
    pub knowledge_store: KnowledgeStore<PB::ProtocolTypes>,
    agents: Vec<Agent<PB>>,
    claims: GlobalClaimList<PB::Claim>,
    pub config_trace: ConfigTrace,

    spawner: Spawner<PB>,

    phantom: PhantomData<PB>,
    /// The number of steps of the trace itself (not of its prior traces) that have been
    /// successfully executed: 0 when a prior trace fails.
    pub executed_until: usize,
    /// The number of steps of each sub-trace that have been successfully executed, indexed by the
    /// number of the sub-trace (see [`StepNumber`]); a sub-trace that has not started has none.
    pub executed_steps: Vec<usize>,
    /// When set, a variable resolved on the claims sees only the claims of the steps before this
    /// one: a term evaluated after the trace reads the claims it read when its step ran.
    claims_before: Option<StepNumber>,
    /// What the security policy knows of the trace of the execution, see
    /// [`SecurityViolationPolicy::facts`].
    violation_facts: Option<Box<dyn std::any::Any>>,
}

impl<PB: ProtocolBehavior> TraceContext<PB> {
    /// Reseeds the RNG of every PUT, see [`Spawner::determinism_reseed`].
    pub fn determinism_reseed(&self) {
        self.spawner.determinism_reseed();
    }
}

impl<PB: ProtocolBehavior> fmt::Display for TraceContext<PB> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "Knowledge [not displaying other fields] (size={}):",
            self.knowledge_store.raw_knowledge.len()
        )?;
        for k in &self.knowledge_store.raw_knowledge {
            write!(f, "\n   {k},          --  {k:?}")?;
        }
        Ok(())
    }
}

impl<PB: ProtocolBehavior + PartialEq> PartialEq for TraceContext<PB> {
    fn eq(&self, other: &Self) -> bool {
        self.agents == other.agents
            && self.spawner == other.spawner
            && self.knowledge_store.same_knowledge(&other.knowledge_store)
            && format!("{:?}", self.claims) == format!("{:?}", other.claims)
            && self.config_trace == other.config_trace
    }
}

impl<PB: ProtocolBehavior> TraceContext<PB> {
    #[must_use]
    pub fn new(spawner: Spawner<PB>) -> Self {
        Self::new_config(spawner, ConfigTrace::default())
    }

    pub fn new_config(spawner: Spawner<PB>, config_trace: ConfigTrace) -> Self {
        // We keep a global list of all claims throughout the execution. Each claim is identified
        // by the AgentName. A rename of an Agent does not interfere with this.
        let claims = GlobalClaimList::<PB::Claim>::new();

        Self {
            knowledge_store: KnowledgeStore::new(),
            agents: vec![],
            claims,
            config_trace,
            spawner,
            phantom: Default::default(),
            executed_until: 0,
            executed_steps: Vec::new(),
            claims_before: None,
            violation_facts: None,
        }
    }

    /// The claims of the execution so far, in the order they were made.
    #[must_use]
    pub fn claims(&self) -> &GlobalClaimList<PB::Claim> {
        &self.claims
    }

    pub fn verify_security_violations(&self) -> Result<(), Error> {
        let claims = self.claims.deref_borrow();
        claims.log();
        let facts: &dyn std::any::Any = match &self.violation_facts {
            Some(facts) => facts.as_ref(),
            None => &(),
        };
        if let Some(msg) = PB::SecurityViolationPolicy::check_violation_with(claims.slice(), facts)
        {
            // [TODO] Lucca: versus checking at each step ? Could detect violation earlier, before a
            // blocking state is reached ? [BENCH] benchmark the efficiency loss of doing so
            // Max: We only check for Finished claims right now, so its fine to check only at the
            // end
            return Err(Error::SecurityClaim(msg));
        }
        Ok(())
    }

    /// Count the number of sub-messages of type `type_id` with the correct source
    pub fn number_matching_message_with_source(
        &self,
        source: Source,
        type_id: TypeId,
        tls_message_type: &Option<<PB::ProtocolTypes as ProtocolTypes>::Matcher>,
    ) -> usize {
        self.knowledge_store
            .number_matching_message_with_source(source, type_id, tls_message_type)
    }

    /// Count the number of sub-messages of type `type_id` in the output message.
    pub fn number_matching_message(
        &self,
        type_id: TypeId,
        tls_message_type: &Option<<PB::ProtocolTypes as ProtocolTypes>::Matcher>,
    ) -> usize {
        self.knowledge_store
            .number_matching_message(type_id, tls_message_type)
    }

    /// The value of a variable of type `query_type_shape` whose source is the agent `agent_name`,
    /// from the claims of the execution so far: see [`Claim::resolve`] (by default, the agent's
    /// last claim of that type).
    #[must_use]
    pub fn find_claim(
        &self,
        agent_name: AgentName,
        query_type_shape: TypeShape<PB::ProtocolTypes>,
    ) -> Option<Box<dyn EvaluatedTerm<PB::ProtocolTypes>>> {
        let claims = self.claims.deref_borrow();
        let mut claims = claims.slice();
        if let Some(before) = &self.claims_before {
            // the claims come in the order of the steps that made them, so those before a step
            // are a prefix
            let end = claims
                .iter()
                .position(|claim| {
                    claim.get_step().map_or(true, |step| {
                        (step.trace, step.step) >= (before.trace, before.step)
                    })
                })
                .unwrap_or(claims.len());
            claims = &claims[..end];
        }
        PB::Claim::resolve(claims, agent_name, &query_type_shape)
    }

    /// Returns the variable which matches best -> highest specificity
    /// If we want a variable with lower specificity, then we can just query less specific
    pub fn find_variable(
        &self,
        query_type_shape: TypeShape<PB::ProtocolTypes>,
        query: &Query<<PB::ProtocolTypes as ProtocolTypes>::Matcher>,
    ) -> Option<&dyn EvaluatedTerm<PB::ProtocolTypes>> {
        log::trace!(
            "Looking for variable in {:?} with query {:?}",
            self.knowledge_store,
            query
        );
        self.knowledge_store.find_variable(query_type_shape, query)
    }

    /// Resolve a `concatenate_all` query: gather every knowledge matching the
    /// query's source / type / matcher (in insertion order), encode each, and
    /// re-read the concatenated bytes into the queried type. Generic — no protocol
    /// knowledge here: the merge is byte-level `encode` + `try_read_bytes`, so it
    /// works for any type whose codec round-trips concatenation (e.g. an SSH
    /// `RawSshMessageFlight`, whose deframer re-frames the joined drains back into
    /// the same message list). Returns an OWNED value (the concatenation does not
    /// exist as a stored knowledge to borrow).
    pub fn find_variable_concat(
        &self,
        query_type_shape: TypeShape<PB::ProtocolTypes>,
        query: &Query<<PB::ProtocolTypes as ProtocolTypes>::Matcher>,
    ) -> Option<Box<dyn EvaluatedTerm<PB::ProtocolTypes>>> {
        let type_id: TypeId = query_type_shape.into();
        let mut bytes: Vec<u8> = Vec::new();
        let mut found = false;
        for knowledge in self
            .knowledge_store
            .knowledges()
            .iter()
            .filter(|raw| query.source.is_none() || query.source.as_ref().unwrap() == &raw.source)
            .flatten()
            .filter(|k| type_id == k.data.type_id() && k.matcher.matches(&query.matcher))
        {
            bytes.extend_from_slice(&PB::any_get_encoding(knowledge.data));
            found = true;
        }
        if !found {
            return None;
        }
        PB::try_read_bytes(&bytes, type_id).ok()
    }

    pub fn spawn(
        &mut self,
        descriptor: &AgentDescriptor<<PB::ProtocolTypes as ProtocolTypes>::PUTConfig>,
    ) -> Result<(), Error> {
        let agent = self.spawner.spawn(&self.claims, descriptor)?;
        self.agents.push(agent);

        Ok(())
    }

    pub fn find_agent_mut(&mut self, name: AgentName) -> Result<&mut Agent<PB>, Error> {
        let mut iter = self.agents.iter_mut();

        iter.find(|agent| agent.name() == name).ok_or_else(|| {
            Error::Agent(format!(
                "Could not find agent {name}. Did you forget to call spawn_agents?"
            ))
        })
    }

    pub fn find_agent(&self, name: AgentName) -> Result<&Agent<PB>, Error> {
        let mut iter = self.agents.iter();
        iter.find(|agent| agent.name() == name).ok_or_else(|| {
            Error::Agent(format!(
                "Could not find agent {name}. Did you forget to call spawn_agents?"
            ))
        })
    }

    #[must_use]
    pub fn agents_successful(&self) -> bool {
        self.agents
            .iter()
            .all(super::agent::Agent::is_state_successful)
    }

    /// Compare with another `TraceContext` and return a Vec of differences
    pub fn compare(
        &self,
        other: &Self,
        descriptors: &Vec<AgentDescriptor<<PB::ProtocolTypes as ProtocolTypes>::PUTConfig>>,
    ) -> Vec<TraceDifference> {
        let mut res = vec![];

        // Decrypting knowledges
        let terms: Vec<Term<PB::ProtocolTypes>> =
            PB::ProtocolTypes::differential_fuzzing_terms_to_eval(descriptors);

        let mut self_store = KnowledgeStore::new();
        let mut other_store = KnowledgeStore::new();

        for t in terms {
            let self_eval = t.evaluate_dy(self);
            let other_eval = t.evaluate_dy(other);
            log::trace!("Evaluate term : {}", t);
            log::trace!("Trying term evaluation for first PUT : {:?}", self_eval);
            log::trace!("Trying term evaluation for second PUT : {:?}", other_eval);
            if let Ok(decrypted) = self_eval {
                self_store.add_raw_boxed_knowledge(
                    decrypted,
                    None,
                    Source::Label(Some("Decryption".into())),
                    None,
                );
            }
            if let Ok(decrypted) = other_eval {
                other_store.add_raw_boxed_knowledge(
                    decrypted,
                    None,
                    Source::Label(Some("Decryption".into())),
                    None,
                );
            }
        }

        // Comparing the claims
        #[cfg(not(feature = "ddyf-disable-claims"))]
        res.extend(
            self.claims
                .compare(&other.claims)
                .err()
                .map_or(vec![], |x| x),
        );

        // Comparing the knowledges
        #[cfg(not(feature = "ddyf-disable-knowledges"))]
        res.extend(
            self.knowledge_store
                .compare(&other.knowledge_store)
                .err()
                .map_or(vec![], |x| x),
        );

        // Comparing the computed terms
        #[cfg(not(feature = "ddyf-disable-decryption"))]
        res.extend(self_store.compare(&other_store).err().map_or(vec![], |x| x));

        res
    }
}

#[derive(Clone, Deserialize, Serialize, Hash, Default)]
pub struct MetadataTrace {
    /// The path focus of the trace, which is used to focus on a specific part of the trace for
    /// HAVOC mutations during a FocusScheduledMutator
    path_focus: Option<TracePath>,
}

#[derive(Clone, Deserialize, Serialize, Hash)]
#[serde(bound = "PT: ProtocolTypes")]
pub struct Trace<PT: ProtocolTypes> {
    pub descriptors: Vec<AgentDescriptor<PT::PUTConfig>>,
    pub steps: Vec<Step<PT>>,
    pub prior_traces: Vec<Trace<PT>>,
    pub metadata_trace: MetadataTrace,
}

/// Identify a step of a trace or of one of its prior traces.
///
/// The sub-traces of a trace (the trace and its prior traces, recursively) are numbered in the
/// order they execute: the prior traces of a trace, in order and each with its own prior traces
/// first, run before the trace that holds them, so the trace itself has the last number (see
/// [`Trace::sub_traces`]). The same number dates the knowledge and the claims of an execution and
/// addresses the steps the mutations change ([`crate::fuzzer::utils::TracePath`]).
///
/// The order of the fields makes the derived order the order of execution.
#[derive(
    Clone, Copy, Debug, Deserialize, Serialize, Hash, PartialEq, Eq, PartialOrd, Ord, Comparable,
)]
pub struct StepNumber {
    /// The number of the sub-trace, see above
    pub trace: usize,
    /// The index of the step in the steps of that sub-trace
    pub step: usize,
}

impl StepNumber {
    pub fn new(trace: usize, step: usize) -> Self {
        Self { trace, step }
    }
}

impl fmt::Display for StepNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "step {} of sub-trace {}", self.step, self.trace)
    }
}

/// Store the result of a trace execution for displaying or serializing
#[derive(Serialize)]
#[serde(bound = "PT: ProtocolTypes")]
pub struct ExecutionResult<PT: ProtocolTypes> {
    put: String,
    error: Option<String>,
    execution: TraceExecution<PT>,
}

impl<PT: ProtocolTypes> ExecutionResult<PT> {
    pub fn from<PB>(
        put: String,
        error: Option<String>,
        trace: &Trace<PT>,
        ctx: TraceContext<PB>,
        export_terms: bool,
        export_knowledges: bool,
        export_claims: bool,
        export_raw: bool,
    ) -> Self
    where
        PB: ProtocolBehavior<ProtocolTypes = PT>,
    {
        let mut ctx = ctx;
        Self {
            put,
            error,
            execution: TraceExecution::from(
                trace,
                &mut ctx,
                export_terms,
                export_knowledges,
                export_claims,
                export_raw,
            ),
        }
    }
}

impl<PT: ProtocolTypes> Display for ExecutionResult<PT> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "Trace execution")?;
        writeln!(f, "PUT: {}\n", self.put)?;

        self.execution.print(f, 0)?;

        match self.error {
            None => writeln!(f, "Success"),
            Some(_) => writeln!(f, "Error : {}", self.error.clone().unwrap_or("".into())),
        }
    }
}

/// Store the result of a trace execution to be printed in the cli or serialized
/// for automated analysis
#[derive(Serialize)]
#[serde(bound = "PT: ProtocolTypes")]
pub struct TraceExecution<PT: ProtocolTypes> {
    prior_traces: Vec<TraceExecution<PT>>,
    agents: Vec<AgentDescriptor<PT::PUTConfig>>,
    /// Total number of step in the trace
    number_of_steps: usize,
    /// Number of steps executed before error
    executed_until: usize,
    /// Execution result of each step
    steps: Vec<StepExecution<PT>>,
    // Other knowledges (eg. post computations)
    extra_knowledges: Option<Vec<(Source, Box<dyn EvaluatedTerm<PT>>)>>,
}

/// Get a trace and return a `TraceExecution` containing the selected informations (terms,
/// knowledges, claims, raw bytes), for the trace and for each of its prior traces.
impl<PT: ProtocolTypes> TraceExecution<PT> {
    pub fn from<PB>(
        trace: &Trace<PT>,
        ctx: &mut TraceContext<PB>,
        export_terms: bool,
        export_knowledges: bool,
        export_claims: bool,
        export_raw: bool,
    ) -> Self
    where
        PB: ProtocolBehavior<ProtocolTypes = PT>,
    {
        // The recipes first, of every sub-trace: they may read any knowledge the execution got
        // before their step, of their (sub-)trace or of a prior trace, and the knowledges are then
        // moved out of the store, step by step.
        let main = trace.main_trace_number();
        let mut execution = Self::actions(trace, 0, main, ctx, export_terms, export_raw);
        execution.take_knowledges_and_claims(trace, 0, ctx, export_knowledges, export_claims);

        execution.extra_knowledges = if export_knowledges {
            Some(
                Self::take_knowledges(ctx, |k| k.step.is_none())
                    .into_iter()
                    .map(|k| (k.source, k.data))
                    .collect(),
            )
        } else {
            None
        };
        execution
    }

    /// The steps of `trace` (whose first sub-trace has the number `first`) and of its prior
    /// traces, with their actions but without knowledge nor claim yet.
    fn actions<PB>(
        trace: &Trace<PT>,
        first: usize,
        main: usize,
        ctx: &mut TraceContext<PB>,
        export_terms: bool,
        export_raw: bool,
    ) -> Self
    where
        PB: ProtocolBehavior<ProtocolTypes = PT>,
    {
        let mut number = first;
        let mut prior_traces = Vec::with_capacity(trace.prior_traces.len());
        for prior in &trace.prior_traces {
            prior_traces.push(Self::actions(
                prior,
                number,
                main,
                ctx,
                export_terms,
                export_raw,
            ));
            number += prior.sub_trace_count();
        }
        // `number` is now the number of `trace` itself

        // What the PUTs received: the execution runs the preprocessed trace.
        let preprocessed = PT::preprocess_trace(trace);
        let executed = preprocessed.as_ref().unwrap_or(trace);

        let mut steps = Vec::with_capacity(trace.steps.len());
        for (idx, step) in trace.steps.iter().enumerate() {
            // the recipe reads the claims it read when its step ran
            ctx.claims_before = Some(StepNumber::new(number, idx));
            let action = ActionType::from(
                step.action.clone(),
                executed.steps.get(idx).map(|s| &s.action),
                export_terms,
                export_raw,
                ctx,
            );
            ctx.claims_before = None;

            steps.push(StepExecution {
                step_number: idx,
                action,
                agent: step.agent,
                knowledges: None,
                claims: None,
            });
        }

        Self {
            prior_traces,
            agents: trace.descriptors.clone(),
            number_of_steps: trace.steps.len(),
            executed_until: if number == main {
                ctx.executed_until
            } else {
                ctx.executed_steps.get(number).copied().unwrap_or(0)
            },
            steps,
            extra_knowledges: None,
        }
    }

    /// Moves to each step of `trace` (whose first sub-trace has the number `first`) and of its
    /// prior traces the knowledges of the store and the claims that step made.
    fn take_knowledges_and_claims<PB>(
        &mut self,
        trace: &Trace<PT>,
        first: usize,
        ctx: &mut TraceContext<PB>,
        export_knowledges: bool,
        export_claims: bool,
    ) where
        PB: ProtocolBehavior<ProtocolTypes = PT>,
    {
        let mut number = first;
        for (execution, prior) in self.prior_traces.iter_mut().zip(&trace.prior_traces) {
            execution.take_knowledges_and_claims(
                prior,
                number,
                ctx,
                export_knowledges,
                export_claims,
            );
            number += prior.sub_trace_count();
        }

        for (idx, step) in self.steps.iter_mut().enumerate() {
            let step_number = Some(StepNumber::new(number, idx));
            if export_knowledges {
                step.knowledges = Some(
                    Self::take_knowledges(ctx, |k| k.step == step_number)
                        .into_iter()
                        .map(|k| k.data)
                        .collect(),
                );
            }
            // the claims emitted at the step
            if export_claims {
                step.claims = Some(
                    ctx.claims
                        .deref_borrow()
                        .iter()
                        .filter(|c| c.get_step() == step_number)
                        .map(|c| c.inner())
                        .collect(),
                );
            }
        }
    }

    /// Moves out of the knowledge store the knowledges that satisfy `take`, in their order.
    fn take_knowledges<PB>(
        ctx: &mut TraceContext<PB>,
        take: impl Fn(&RawKnowledge<PT>) -> bool,
    ) -> Vec<RawKnowledge<PT>>
    where
        PB: ProtocolBehavior<ProtocolTypes = PT>,
    {
        // TODO : Bump rust version to 1.87 to use `extract_if` instead of mem:swap code
        let mut taken = Vec::new();
        let mut old_knowledges = Vec::new();
        mem::swap(&mut old_knowledges, &mut ctx.knowledge_store.raw_knowledge);
        for k in old_knowledges {
            if take(&k) {
                taken.push(k);
            } else {
                ctx.knowledge_store.raw_knowledge.push(k);
            }
        }
        taken
    }

    pub fn print(&self, f: &mut std::fmt::Formatter<'_>, depth: usize) -> std::fmt::Result {
        let tabs = "\t".repeat(depth);

        for (idx, p) in self.prior_traces.iter().enumerate() {
            writeln!(f, "{tabs}==== Executing prior trace #{} ====", idx)?;
            p.print(f, depth + 1)?;
        }

        writeln!(f, "{tabs}Agents:")?;
        for (idx, agent) in self.agents.iter().enumerate() {
            writeln!(f, "{tabs}\t {}: {:?}", idx, agent)?;
        }

        writeln!(f, "{tabs} Executed until step {}", self.executed_until)?;

        writeln!(f)?;

        for s in &self.steps {
            s.print(f, depth)?;
        }

        if let Some(knowledges) = &self.extra_knowledges {
            println!("{tabs}Extra knowledges :");
            for k in knowledges {
                println!("{tabs}>>> [{}] {:?}", k.0, k.1);
            }
        }

        writeln!(f)
    }
}

#[derive(Serialize)]
#[serde(bound = "PT: ProtocolTypes")]
pub struct StepExecution<PT: ProtocolTypes> {
    step_number: usize,
    action: ActionType,
    agent: AgentName,
    knowledges: Option<Vec<Box<dyn EvaluatedTerm<PT>>>>,
    claims: Option<Vec<Box<dyn EvaluatedTerm<PT>>>>,
}

#[derive(Serialize)]
enum ActionType {
    Input {
        recipe: Option<String>,
        raw: Option<String>,
        precomputations: Option<Vec<(String, String)>>,
    },
    Output,
}

impl ActionType {
    /// `value` is the action as the trace stores it, whose recipe `export_terms` shows.
    /// `executed` is the same action after `ProtocolTypes::preprocess_trace`, whose bytes
    /// `export_raw` shows: they are what the PUT received.
    fn from<PB: ProtocolBehavior>(
        value: Action<PB::ProtocolTypes>,
        executed: Option<&Action<PB::ProtocolTypes>>,
        export_terms: bool,
        export_raw: bool,
        ctx: &TraceContext<PB>,
    ) -> Self {
        match value {
            Input(input_action) => {
                let sent = match executed {
                    Some(Input(executed)) => &executed.recipe,
                    _ => &input_action.recipe,
                };
                ActionType::Input {
                    recipe: match export_terms {
                        true => Some(input_action.recipe.to_string()),
                        false => None,
                    },
                    raw: match export_raw {
                        true => match sent.evaluate(ctx) {
                            Ok(v) => Some(
                                v.iter()
                                    .map(|b| format!("{:02x}", b).to_string())
                                    .collect::<String>(),
                            ),
                            Err(_) => None,
                        },
                        false => None,
                    },
                    precomputations: match export_terms {
                        true => Some(
                            input_action
                                .precomputations
                                .iter()
                                .map(|p| {
                                    (p.label.clone().unwrap_or("".into()), p.recipe.to_string())
                                })
                                .collect(),
                        ),
                        false => None,
                    },
                }
            }
            Action::Output(_) => ActionType::Output,
        }
    }
}

/// Allow serializing Box<dyn EvaluatedTerm<_>>
impl<PT: ProtocolTypes> Serialize for Box<dyn EvaluatedTerm<PT>> {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&format!("{:?}", self))
    }
}

impl<PT: ProtocolTypes> StepExecution<PT> {
    pub fn print(&self, f: &mut std::fmt::Formatter<'_>, depth: usize) -> std::fmt::Result {
        let tabs = "\t".repeat(depth);
        writeln!(f, "{tabs}==== Executing step #{} ====", self.step_number)?;

        match &self.action {
            ActionType::Input {
                recipe,
                raw,
                precomputations,
            } => {
                println!("{tabs}Action: Input (attacker -> agent.{})", self.agent);
                if let Some(p) = precomputations {
                    for (precomputation_name, precomputation_recipe) in p {
                        println!(
                            "{tabs}Precomputation {}: {}",
                            precomputation_name, precomputation_recipe
                        );
                    }
                }
                if let Some(r) = raw {
                    println!("{tabs}Raw: {}", r);
                }
                if let Some(r) = recipe {
                    println!("{tabs}Term: {}", r);
                }
            }
            ActionType::Output => {
                println!("{tabs}Action: Output (agent.{} -> attacker)", self.agent);
            }
        }

        if let Some(knowledges) = &self.knowledges {
            for k in knowledges {
                println!("{tabs}>>> {:?}", k);
            }
        }
        if let Some(claims) = &self.claims {
            for c in claims {
                println!("{tabs}+++ {:?}", c);
            }
        }

        writeln!(f)
    }
}

/// A [`Trace`] consists of several [`Step`]s. Each has either a [`OutputAction`] or an
/// [`InputAction`]. Each [`Step`]s references an [`Agent`] by name. Furthermore, a trace also has a
/// list of *`AgentDescriptors`* which act like a blueprint to spawn [`Agent`]s with a corresponding
/// server or client role and a specific TLs version. Essentially they are an [`Agent`] without a
/// stream.
impl<PT: ProtocolTypes> Trace<PT> {
    /// The trace and its prior traces, recursively, in the order they execute: the prior traces of
    /// a trace, each with its own prior traces first, then the trace itself. The index of a
    /// sub-trace in this list is its number, the `trace` of a [`StepNumber`]; the trace itself is
    /// the last one.
    #[must_use]
    pub fn sub_traces(&self) -> Vec<&Self> {
        let mut sub_traces = Vec::with_capacity(1 + self.prior_traces.len());
        self.collect_sub_traces(&mut sub_traces);
        sub_traces
    }

    fn collect_sub_traces<'a>(&'a self, sub_traces: &mut Vec<&'a Self>) {
        for prior in &self.prior_traces {
            prior.collect_sub_traces(sub_traces);
        }
        sub_traces.push(self);
    }

    /// The number of sub-traces: the trace and its prior traces, recursively.
    #[must_use]
    pub fn sub_trace_count(&self) -> usize {
        1 + self
            .prior_traces
            .iter()
            .map(Self::sub_trace_count)
            .sum::<usize>()
    }

    /// The number of the trace itself among its sub-traces (the last one).
    #[must_use]
    pub fn main_trace_number(&self) -> usize {
        self.sub_trace_count() - 1
    }

    /// The step `step` of the trace itself (not of a prior trace).
    #[must_use]
    pub fn main_step_number(&self, step: usize) -> StepNumber {
        StepNumber::new(self.main_trace_number(), step)
    }

    /// The sub-trace numbered `number`, see [`Self::sub_traces`].
    #[must_use]
    pub fn sub_trace(&self, number: usize) -> Option<&Self> {
        let mut first = 0;
        for prior in &self.prior_traces {
            let count = prior.sub_trace_count();
            if number < first + count {
                return prior.sub_trace(number - first);
            }
            first += count;
        }
        (number == first).then_some(self)
    }

    /// The sub-trace numbered `number`, see [`Self::sub_traces`].
    pub fn sub_trace_mut(&mut self, number: usize) -> Option<&mut Self> {
        let mut first = 0;
        for index in 0..self.prior_traces.len() {
            let count = self.prior_traces[index].sub_trace_count();
            if number < first + count {
                return self.prior_traces[index].sub_trace_mut(number - first);
            }
            first += count;
        }
        (number == first).then_some(self)
    }

    /// The step `number` of a sub-trace, see [`StepNumber`].
    #[must_use]
    pub fn step(&self, number: &StepNumber) -> Option<&Step<PT>> {
        self.sub_trace(number.trace)?.steps.get(number.step)
    }

    /// The step `number` of a sub-trace, see [`StepNumber`].
    pub fn step_mut(&mut self, number: &StepNumber) -> Option<&mut Step<PT>> {
        self.sub_trace_mut(number.trace)?.steps.get_mut(number.step)
    }

    /// Every step of the trace and of its prior traces, in the order they execute, with its
    /// number.
    pub fn numbered_steps(&self) -> impl Iterator<Item = (StepNumber, &Step<PT>)> {
        self.sub_traces()
            .into_iter()
            .enumerate()
            .flat_map(|(number, sub_trace)| {
                sub_trace
                    .steps
                    .iter()
                    .enumerate()
                    .map(move |(step, s)| (StepNumber::new(number, step), s))
            })
    }

    /// Every step of the trace and of its prior traces, in the order they execute.
    pub fn all_steps_mut(&mut self) -> Vec<&mut Step<PT>> {
        let mut steps = Vec::new();
        self.collect_steps_mut(&mut steps);
        steps
    }

    fn collect_steps_mut<'a>(&'a mut self, steps: &mut Vec<&'a mut Step<PT>>) {
        let Self {
            prior_traces,
            steps: own_steps,
            ..
        } = self;
        for prior in prior_traces {
            prior.collect_steps_mut(steps);
        }
        steps.extend(own_steps.iter_mut());
    }

    /// The number of steps of the trace and of its prior traces.
    #[must_use]
    pub fn total_steps(&self) -> usize {
        self.sub_traces().iter().map(|t| t.steps.len()).sum()
    }

    /// Recursively collect all agent descriptors from this trace and its prior traces.
    /// This is needed for differential testing: agents in prior traces must also be
    /// mapped to the correct PUT, otherwise they silently fall back to the default.
    pub fn all_descriptors(&self) -> Vec<&AgentDescriptor<PT::PUTConfig>> {
        let mut result: Vec<&AgentDescriptor<PT::PUTConfig>> = Vec::new();
        for prior in &self.prior_traces {
            result.extend(prior.all_descriptors());
        }
        result.extend(self.descriptors.iter());
        result
    }

    /// Gives an agent to each descriptor of this trace (not of its prior traces), in `ctx`, where
    /// the agents of the sub-traces executed before live.
    ///
    /// A descriptor takes over an agent of an earlier sub-trace when its configuration allows it
    /// ([`ProtocolDescriptorConfig::allows_reuse`]) and the agent is reusable with it; an agent is
    /// taken over once at most. Otherwise the descriptor gets a new agent. An agent of an earlier
    /// sub-trace that no descriptor took over and that has the name of one of this trace's agents
    /// is removed: a step names one agent only.
    ///
    /// [`ProtocolDescriptorConfig::allows_reuse`]: crate::agent::ProtocolDescriptorConfig::allows_reuse
    pub fn spawn_agents<PB: ProtocolBehavior<ProtocolTypes = PT>>(
        &self,
        ctx: &mut TraceContext<PB>,
    ) -> Result<(), Error> {
        use crate::agent::ProtocolDescriptorConfig;

        let mut taken = vec![false; ctx.agents.len()];
        for descriptor in &self.descriptors {
            let reusable = if descriptor.protocol_config.allows_reuse() {
                (0..ctx.agents.len())
                    .find(|&i| !taken[i] && ctx.agents[i].is_reusable_with(descriptor))
            } else {
                None
            };
            let index = if let Some(index) = reusable {
                crate::vendor_time::time(|| ctx.agents[index].reset(descriptor))?;
                index
            } else {
                crate::vendor_time::time(|| ctx.spawn(descriptor))?;
                taken.push(false);
                ctx.agents.len() - 1
            };
            taken[index] = true;

            let mut i = 0;
            while i < ctx.agents.len() {
                if !taken[i] && ctx.agents[i].name() == descriptor.name {
                    log::debug!(
                        "agent {} of an earlier sub-trace replaced by a new one",
                        descriptor.name
                    );
                    ctx.agents.remove(i);
                    taken.remove(i);
                } else {
                    i += 1;
                }
            }
        }

        Ok(())
    }

    /// Executes the trace until its step `stop_at_step` (excluded), after its prior traces, see
    /// [`Self::execute_until_wrap`].
    pub fn execute_until_step_wrap<PB>(
        &self,
        ctx: &mut TraceContext<PB>,
        stop_at_step: usize,
        trace_number: &mut usize,
        check_security_violation: bool,
    ) -> Result<(), Error>
    where
        PB: ProtocolBehavior<ProtocolTypes = PT>,
    {
        let stop = StepNumber::new(*trace_number + self.main_trace_number(), stop_at_step);
        self.execute_until_wrap(ctx, stop, trace_number, check_security_violation)
    }

    /// Executes the sub-traces of the trace in order (see [`Trace::sub_traces`]) until the step
    /// `stop` (excluded), which may be a step of a prior trace: the sub-traces before the one of
    /// `stop` run in full, the ones after it do not run. `trace_number` is the number of the first
    /// sub-trace (0 for a whole execution); it ends past the last sub-trace that ran.
    ///
    /// Whole-trace preprocessing funnel (see [`ProtocolTypes::preprocess_trace`]). EVERY
    /// execution passes through here — the fuzz loop and its introspection stage
    /// (`crate::fuzzer::libafl_setup`), prior-trace sub-executions (each sub-trace is preprocessed
    /// before it runs), and every CLI / unit-test replay — so a trace reproduces the SAME way
    /// however it is reached.
    ///
    /// Default is a no-op for every protocol (returns `None` => `effective` borrows `self`, no
    /// clone), keeping the hot path allocation-free. A protocol returning `Some(rewritten)` runs
    /// that throwaway copy for this call while the stored testcase stays pristine. The rewrite
    /// preserves the step count, so `stop` (an index into the same step list) stays valid, and it
    /// is idempotent (a second pass finds nothing to rewrite and returns `None`).
    ///
    /// [`TraceContext::executed_until`] counts the steps of the trace itself that ran, and
    /// [`TraceContext::executed_steps`] those of each sub-trace.
    pub fn execute_until_wrap<PB>(
        &self,
        ctx: &mut TraceContext<PB>,
        stop: StepNumber,
        trace_number: &mut usize,
        check_security_violation: bool,
    ) -> Result<(), Error>
    where
        PB: ProtocolBehavior<ProtocolTypes = PT>,
    {
        let main = *trace_number + self.main_trace_number();
        ctx.executed_until = 0;
        if check_security_violation {
            // the whole trace, prior traces included: what the policy knows of the execution
            ctx.violation_facts = Some(PB::SecurityViolationPolicy::facts(self));
        }
        self.execute_sub_traces(ctx, stop, main, trace_number, check_security_violation)
            .map(|_stopped| ())
    }

    /// Preprocesses the trace and executes its sub-traces, see [`Self::execute_until_wrap`]
    /// (`main` is the number of the trace the whole execution was asked for). Returns whether the
    /// execution reached `stop`, in which case nothing after it runs.
    fn execute_sub_traces<PB>(
        &self,
        ctx: &mut TraceContext<PB>,
        stop: StepNumber,
        main: usize,
        trace_number: &mut usize,
        check_security_violation: bool,
    ) -> Result<bool, Error>
    where
        PB: ProtocolBehavior<ProtocolTypes = PT>,
    {
        let preprocessed = PT::preprocess_trace(self);
        let effective = preprocessed.as_ref().unwrap_or(self);
        effective.execute_sub_traces_inner(ctx, stop, main, trace_number, check_security_violation)
    }

    fn execute_sub_traces_inner<PB>(
        &self,
        ctx: &mut TraceContext<PB>,
        stop: StepNumber,
        main: usize,
        trace_number: &mut usize,
        check_security_violation: bool,
    ) -> Result<bool, Error>
    where
        PB: ProtocolBehavior<ProtocolTypes = PT>,
    {
        for trace in &self.prior_traces {
            let stopped = trace
                .execute_sub_traces(ctx, stop, main, trace_number, check_security_violation)
                .map_err(|e| {
                    log::warn!("[execute_until_wrap] fail executing prior traces {trace}");
                    e
                })?;
            if stopped {
                return Ok(true);
            }
        }

        let number = *trace_number;
        self.spawn_agents(ctx)?;
        let end = if stop.trace == number {
            stop.step
        } else {
            self.steps.len()
        };
        let steps = &self.steps[0..end];
        if ctx.executed_steps.len() <= number {
            ctx.executed_steps.resize(number + 1, 0);
        }
        ctx.executed_steps[number] = 0;
        for (i, step) in steps.iter().enumerate() {
            log::debug!("Executing step #{} (sub-trace {})", i, number);
            step.execute(StepNumber::new(number, i), ctx)?;

            if check_security_violation {
                ctx.verify_security_violations()?;
            }
            ctx.executed_steps[number] = i + 1;
            if number == main {
                ctx.executed_until = i + 1;
            }
        }

        *trace_number += 1;

        Ok(stop.trace == number)
    }

    /// Executes the trace until its step `stop_at_step` (excluded), after its prior traces, and
    /// counts the execution in the fuzzer's statistics, see [`Self::execute_until`].
    pub fn execute_until_step<PB>(
        &self,
        ctx: &mut TraceContext<PB>,
        stop_at_step: usize,
        trace_number: &mut usize,
        check_security_violation: bool,
    ) -> Result<(), Error>
    where
        PB: ProtocolBehavior<ProtocolTypes = PT>,
    {
        let stop = StepNumber::new(*trace_number + self.main_trace_number(), stop_at_step);
        self.execute_until(ctx, stop, trace_number, check_security_violation)
    }

    /// [`Self::execute_until_wrap`], counted in the fuzzer's statistics (`ALL_EXEC`, the errors).
    pub fn execute_until<PB>(
        &self,
        ctx: &mut TraceContext<PB>,
        stop: StepNumber,
        trace_number: &mut usize,
        check_security_violation: bool,
    ) -> Result<(), Error>
    where
        PB: ProtocolBehavior<ProtocolTypes = PT>,
    {
        ALL_EXEC.increment();

        // `execute_until_wrap` applies the whole-trace preprocessing hook
        // (`ProtocolTypes::preprocess_trace`) itself, so prior-trace sub-executions and the
        // fuzzer's introspection stage get the SAME rewrite as this top-level call (previously
        // they bypassed it). This method keeps only the ALL_EXEC accounting around that call.
        let res = self.execute_until_wrap(ctx, stop, trace_number, check_security_violation);

        if let Err(e) = res {
            match &e {
                Error::Fn(_) => ERROR_FN.increment(),
                Error::Term(_e) => ERROR_TERM.increment(),
                Error::TermBug(_e) => ERROR_TERMBUG.increment(),
                Error::Put(_) => ERROR_PUT.increment(),
                Error::Codec(_) => ERROR_CODEC.increment(),
                Error::IO(_) => ERROR_IO.increment(),
                Error::Agent(_) => ERROR_AGENT.increment(),
                Error::Stream(_) => ERROR_STREAM.increment(),
                Error::Extraction() => ERROR_EXTRACTION.increment(),
                Error::SecurityClaim(_) => {}
                Error::Difference {
                    put1_status: _,
                    put2_status: _,
                    differences: _,
                } => {}
            }
            return Err(e);
        }

        ALL_EXEC_SUCCESS.increment();
        if cfg!(feature = "introspection") && ctx.agents_successful() {
            ALL_EXEC_AGENT_SUCCESS.increment();
        }

        Ok(())
    }

    pub fn execute<PB>(
        &self,
        ctx: &mut TraceContext<PB>,
        trace_number: &mut usize,
        check_security_violation: bool,
    ) -> Result<(), Error>
    where
        PB: ProtocolBehavior<ProtocolTypes = PT>,
    {
        self.execute_until_step(
            ctx,
            self.steps.len(),
            trace_number,
            check_security_violation,
        )
    }

    pub fn serialize_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(&self)
    }

    pub fn deserialize_postcard(slice: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes::<Self>(slice)
    }

    /// The payloads of the recipes of the trace and of its prior traces, in the order the steps
    /// execute.
    #[must_use]
    pub fn all_payloads(&self) -> Vec<&Payloads> {
        self.numbered_steps()
            .filter_map(|(_, e)| match &e.action {
                Input(r) => Some(&r.recipe),
                _ => None,
            })
            .flat_map(|t| t.all_payloads())
            .collect()
    }

    /// The payloads of the recipes of the trace and of its prior traces, in the order the steps
    /// execute.
    pub fn all_payloads_mut(&mut self) -> Vec<&mut Payloads> {
        self.all_steps_mut()
            .into_iter()
            .filter_map(|e| match &mut e.action {
                Input(r) => Some(&mut r.recipe),
                _ => None,
            })
            .flat_map(|t| t.all_payloads_mut())
            .collect()
    }

    /// Whether no recipe of the trace and of its prior traces has a payload.
    #[must_use]
    pub fn is_symbolic(&self) -> bool {
        self.numbered_steps().all(|(_, e)| match &e.action {
            Input(r) => r.recipe.is_symbolic(),
            _ => true,
        })
    }

    /// Remove the steps of the trace itself after (excluding) `after_step`
    pub fn truncate_at_step(&mut self, after_step: usize) {
        log::debug!("Truncating trace at step {after_step}");
        self.steps.truncate(after_step);
    }

    /// Size of trace and of its prior traces (summing all input sizes, counting one for output)
    pub fn size(&self) -> usize {
        self.numbered_steps()
            .fold(0, |acc, (_, s)| match &s.action {
                Action::Input(inp) => acc + inp.recipe.size(),
                Action::Output(_) => acc + 1,
            })
    }

    /// Sets in the metadata the focus of the trace to a specific [`TracePath`].
    pub fn set_focus(&mut self, trace_path: TracePath) {
        log::debug!("[Set_focus] Setting focus to {trace_path:?}");
        self.metadata_trace.path_focus = Some(trace_path);
    }

    /// Clear from the metadata any focus
    pub fn clear_focus(&mut self) {
        log::debug!("[clear_focus] clear focus");
        self.metadata_trace.path_focus = None;
    }

    /// Returns the current focus path from the metadata, if any
    pub fn get_focus(&self) -> Option<&TracePath> {
        log::debug!("[get_focus] get_focus {:?}", self.metadata_trace.path_focus);
        self.metadata_trace.path_focus.as_ref()
    }
}
impl<PT: ProtocolTypes> Default for Trace<PT> {
    fn default() -> Self {
        Self {
            descriptors: vec![],
            steps: vec![],
            prior_traces: vec![],
            metadata_trace: Default::default(),
        }
    }
}

impl<PT: ProtocolTypes> fmt::Debug for Trace<PT> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Trace with {} steps", self.steps.len())
    }
}

impl<PT: ProtocolTypes> fmt::Display for Trace<PT> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "Trace:")?;
        self.fmt_steps(f, 0)
    }
}

impl<PT: ProtocolTypes> Trace<PT> {
    /// The prior traces (indented one level deeper), then the steps of the trace, one per line.
    fn fmt_steps(&self, f: &mut fmt::Formatter, depth: usize) -> fmt::Result {
        let indent = "  ".repeat(depth);
        for (index, prior) in self.prior_traces.iter().enumerate() {
            write!(f, "\n{indent}Prior trace #{index}:")?;
            prior.fmt_steps(f, depth + 1)?;
        }
        if !self.prior_traces.is_empty() {
            write!(f, "\n{indent}Steps:")?;
        }
        for step in &self.steps {
            write!(f, "\n{indent}{} -> {}", step.agent, step.action)?;
        }
        Ok(())
    }
}

impl<PT: ProtocolTypes> AsRef<Self> for Trace<PT> {
    fn as_ref(&self) -> &Self {
        self
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Hash)]
#[serde(bound = "PT: ProtocolTypes")]
pub struct Step<PT: ProtocolTypes> {
    pub agent: AgentName,
    pub action: Action<PT>,
}

impl<PT: ProtocolTypes> Step<PT> {
    pub fn execute<PB>(
        &self,
        step_number: StepNumber,
        ctx: &mut TraceContext<PB>,
    ) -> Result<(), Error>
    where
        PB: ProtocolBehavior<ProtocolTypes = PT>,
    {
        match &self.action {
            Action::Input(input) => {
                let exec = input.execute(self.agent, ctx);
                // NOTE force output after each InputAction step
                let _ = (OutputAction {
                    phantom: Default::default(),
                })
                .read_state(self.agent, step_number, ctx);
                exec
            }
            Action::Output(output) => output.execute(self.agent, step_number, ctx),
        }
    }
}

/// There are two action types [`OutputAction`] and [`InputAction`].
///
/// Both actions drive the internal state machine of an [`Agent`] forward by calling `progress()`.
/// The [`OutputAction`] first forwards the state machine and then extracts knowledge from the
/// TLS messages produced by the underlying stream by calling  `take_message_from_outbound(...)`.
/// The [`InputAction`] evaluates the recipe term and injects the newly produced message
/// into the *inbound channel* of the [`Agent`] referenced through the corresponding [`Step`]s
/// by calling `add_to_inbound(...)` and then drives the state machine forward.
/// Therefore, the difference is that one step *increases* the knowledge of the attacker,
/// whereas the other action *uses* the available knowledge.
#[derive(Serialize, Deserialize, Clone, Debug, Hash)]
#[serde(bound = "PT: ProtocolTypes")]
pub enum Action<PT: ProtocolTypes> {
    Input(InputAction<PT>),
    Output(OutputAction<PT>),
}

impl<PT: ProtocolTypes> fmt::Display for Action<PT> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Input(input) => write!(f, "{input}"),
            Self::Output(output) => write!(f, "{output}"),
        }
    }
}

/// Advance the [`Agent`]'s state and process the produced output.
///
/// The [`OutputAction`] first forwards the state machine and then extracts knowledge from the TLS
/// messages produced by the underlying stream by calling  `take_message_from_outbound(...)`. An
/// output action is automatically called after each input step.
#[derive(Serialize, Deserialize, Clone, Debug, Hash)]
pub struct OutputAction<PT> {
    phantom: PhantomData<PT>,
}

impl<PT: ProtocolTypes> OutputAction<PT> {
    #[must_use]
    pub fn new_step(agent: AgentName) -> Step<PT> {
        Step {
            agent,
            action: Action::Output(Self {
                phantom: Default::default(),
            }),
        }
    }

    fn execute<PB>(
        &self,
        agent_name: AgentName,
        step: StepNumber, // the current step of the trace
        ctx: &mut TraceContext<PB>,
    ) -> Result<(), Error>
    where
        PB: ProtocolBehavior<ProtocolTypes = PT>,
    {
        let agent = ctx.find_agent_mut(agent_name)?;
        crate::vendor_time::time(|| agent.progress())?;

        self.read_state(agent_name, step.clone(), ctx)?;

        Ok(())
    }

    fn read_state<PB>(
        &self,
        agent_name: AgentName,
        step: StepNumber,
        ctx: &mut TraceContext<PB>,
    ) -> Result<(), Error>
    where
        PB: ProtocolBehavior<ProtocolTypes = PT>,
    {
        let source = Source::Agent(agent_name);
        let agent = ctx.find_agent_mut(agent_name)?;

        let mut flight = None;

        let res = crate::vendor_time::time(|| agent.take_message_from_outbound(&mut flight));

        if let Some(opaque_flight) = flight {
            ctx.knowledge_store.add_raw_knowledge(
                opaque_flight.clone(),
                Some(step.clone()),
                source.clone(),
                None,
            );

            if let Ok(flight) = TryInto::<PB::ProtocolMessageFlight>::try_into(opaque_flight) {
                ctx.knowledge_store
                    .add_raw_knowledge(flight, Some(step.clone()), source, None);
            }
        }

        // Iterate on claimlist from the end to set the step number on the last claims collected
        for claim in ctx.claims.deref_borrow_mut().iter_mut().rev() {
            if claim.get_step().is_none() {
                // if the claim doesn't have a step number, it has been created during the last step
                claim.set_step(Some(step.clone()));
            } else {
                // all prior claims should already have a number
                break;
            }
        }

        res
    }
}

impl<PT: ProtocolTypes> fmt::Display for OutputAction<PT> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OutputAction")
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Hash)]
#[serde(bound = "PT: ProtocolTypes")]
pub struct Precomputation<PT: ProtocolTypes> {
    pub label: Option<String>,
    pub recipe: Term<PT>,
}

/// Provide inputs to the [`Agent`].
///
/// The [`InputAction`] evaluates the recipe term and injects the newly produced message
/// into the *inbound channel* of the [`Agent`] referenced through the corresponding [`Step`]s
/// by calling `add_to_inbound(...)` and then drives the state machine forward.
#[derive(Serialize, Deserialize, Clone, Debug, Hash)]
#[serde(bound = "PT: ProtocolTypes")]
pub struct InputAction<PT: ProtocolTypes> {
    pub precomputations: Vec<Precomputation<PT>>,
    pub recipe: Term<PT>,
}

/// Processes messages in the inbound channel. Uses the recipe field to evaluate to a rustls Message
/// or a `MultiMessage`.
impl<PT: ProtocolTypes> InputAction<PT> {
    pub fn new_step(agent: AgentName, recipe: Term<PT>) -> Step<PT> {
        Step {
            agent,
            action: Action::Input(Self {
                recipe,
                precomputations: vec![],
            }),
        }
    }

    /// Evaluates the precomputations in order and stores each result as `Source::Label` knowledge
    /// before evaluating the next, so later precomputations and the recipe can read the earlier
    /// ones by label. Code that evaluates a term of this step's recipe outside `Self::execute`
    /// (`MakeMessage`, `ReadMessage`) must run them first.
    pub fn execute_precomputations<PB>(&self, ctx: &mut TraceContext<PB>) -> Result<(), Error>
    where
        PB: ProtocolBehavior<ProtocolTypes = PT>,
    {
        for precomputation in &self.precomputations {
            let eval = precomputation.recipe.evaluate_dy(ctx)?; // We do not accept payloads in precomputation recipes
            ctx.knowledge_store.add_raw_boxed_knowledge(
                eval,
                None,
                Source::Label(precomputation.label.clone()),
                Some(precomputation.recipe.clone()),
            );
        }
        Ok(())
    }

    fn execute<PB>(&self, agent_name: AgentName, ctx: &mut TraceContext<PB>) -> Result<(), Error>
    where
        PB: ProtocolBehavior<ProtocolTypes = PT>,
    {
        self.execute_precomputations(ctx)?;

        // term evaluation is puffin's work; delivering and processing, the PUT's
        // (crate::vendor_time)
        let message = self.recipe.evaluate(ctx)?;
        let agent = ctx.find_agent_mut(agent_name)?;

        crate::vendor_time::time(|| {
            agent.add_to_inbound(&message);
            agent.progress()
        })
    }
}

impl<PT: ProtocolTypes> fmt::Display for InputAction<PT> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "InputAction:\n{}", self.recipe)
    }
}

/// This macro defines the precomputation syntax to add precomputations to an input action step
///
/// Example of precomputation with TLS
///
/// ```ignore
/// input_action! {
///     // Here we are precomputing a decryption of TLS extension and using it in the following term
///     "decrypted_extensions" = term!{fn_decrypt_handshake_flight(
///         ((server, 0)/MessageFlight),
///         (@server_hello_transcript),
///         (fn_get_server_key_share(((server, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ServerHello)))]))),
///         fn_no_psk,
///         fn_named_group_secp384r1,
///         fn_true,
///         fn_seq_0  // sequence 0
///     )}
///     =>
///     // This term will be sent to the PUT by the input action
///     term!{fn_append_transcript(
///         (@server_hello_transcript),
///         (
///             // We can query our precomputation
///             (!"decrypted_extensions", 0)[
///                 Some(TlsQueryMatcher::Handshake(Some(HandshakeType::EncryptedExtensions)))
///             ] / Message
///         )
///     )}
/// };
/// ```
///
/// The following syntaxes are accepted :
/// ```ignore
/// # use puffin::input_action;
/// # use puffin::term;
/// # use puffin::trace::Precomputation;
/// # use puffin::trace::InputAction;
///
/// input_action!{term!{fn_msg()}};
/// input_action!{term!{fn_precomputation()} => term!{fn_msg()}};
/// input_action!{"this_is_a_label" = term!{fn_precomputation()} => term!{fn_msg()}};
/// input_action!{
///     "this_is_a_label" = term!{fn_precomputation_1()} =>
///         term!{fn_precomputation_2()} =>
///             term!{fn_msg()}
/// };
/// // the latter is equivalent to
/// input_action!{
///     "this_is_a_label" = term!{fn_precomputation_1()}, term!{fn_precomputation_2()} =>
///         term!{fn_msg()}
/// };
/// ```
///
/// All the previous examples respectively produce
/// ```ignore
/// # use puffin::trace::Precomputation;
/// # use puffin::trace::InputAction;
/// # use puffin::term;
/// # use crate::algebra::test_signature::fn_msg;
///
/// InputAction {
///     recipe: term!{fn_msg()},
///     precomputations: vec![],
/// };
/// InputAction {
///     recipe: term!{fn_msg()},
///     precomputations: vec![Precomputation{label: "".into(), recipe: term!{fn_precomputation()}}],
/// };
/// InputAction {
///     recipe: term!{fn_msg()},
///     precomputations: vec![Precomputation{label: "this_is_a_label".into(), recipe:
/// term!{fn_precomputation()}}], };
/// InputAction {
///     recipe: term!{fn_msg()},
///     precomputations: vec![
///         Precomputation{label: "this_is_a_label".into(), recipe: term!{fn_precomputation_1()}},
///         Precomputation{label: "".into(), recipe: term!{fn_precomputation_2()}}
///     ],
/// };
/// ```
#[macro_export]
macro_rules! input_action {
    (@internal [$($label:expr, $precomp:expr);+] $recipe:expr) => {
        InputAction {
            recipe: $recipe,
            precomputations: vec![$(Precomputation{label: $label, recipe: $precomp}),*],
        }
    };

    (@internal [$($precomps:tt)+] $other_name:literal = $other_precomp:expr => $($tail:tt)+) => {
        input_action!{@internal [$($precomps)+; Some($other_name.into()), $other_precomp] $($tail)+ }
    };

    (@internal [$($precomps:tt)+] $other_name:literal = $other_precomp:expr, $($tail:tt)+) => {
        input_action!{@internal [$($precomps)+; Some($other_name.into()), $other_precomp] $($tail)+ }
    };

    (@internal [$($precomps:tt)+] $other_precomp:expr => $($tail:tt)+) => {
        input_action!{@internal [$($precomps)+; None, $other_precomp] $($tail)+ }
    };

    (@internal [$($precomps:tt)+] $other_precomp:expr, $($tail:tt)+) => {
        input_action!{@internal [$($precomps)+; None, $other_precomp] $($tail)+ }
    };

    ($precomp_name:literal = $precomp:expr => $($tail:tt)+) => {
        input_action!{@internal [Some($precomp_name.into()), $precomp] $($tail)+ }
    };

    ($precomp_name:literal = $precomp:expr , $($tail:tt)+) => {
        input_action!{@internal [Some($precomp_name.into()), $precomp] $($tail)+ }
    };

    ($precomp:expr => $($tail:tt)+) => {
        input_action!{@internal [None, $precomp] $($tail)+ }
    };

    ($precomp:expr, $($tail:tt)+) => {
        input_action!{@internal [None, $precomp] $($tail)+ }
    };

    ($recipe:expr) => {
        InputAction {
            recipe: $recipe,
            precomputations: vec![],
        }
    };
}

#[cfg(test)]
mod tests {
    use crate::algebra::test_signature::{
        fn_encrypt12, fn_finished, fn_new_random, fn_seq_0, fn_seq_1,
    };
    use crate::term;
    use crate::trace::{InputAction, Precomputation};

    #[test]
    fn test_input_action_macro() {
        let action0 = input_action! {term!{fn_seq_0()}};
        assert_eq!(action0.precomputations.len(), 0);

        let action1 = input_action! {
            term!{fn_new_random()} =>
                "a" = term!{fn_new_random()} =>
                    term!{
                        fn_encrypt12(fn_finished,fn_seq_0)
                    }
        };
        assert_eq!(action1.precomputations.len(), 2);
        assert_eq!(action1.precomputations[0].label, None);
        assert_eq!(action1.precomputations[1].label, Some("a".into()));

        let action2 = input_action! {
            "a" = term!{fn_new_random()}, "b" = term!{fn_finished()} =>
                term!{
                    fn_encrypt12(fn_finished,fn_seq_0)
                }
        };
        assert_eq!(action2.precomputations.len(), 2);
        assert_eq!(action2.precomputations[0].label, Some("a".into()));
        assert_eq!(action2.precomputations[1].label, Some("b".into()));

        let action3 = input_action! {
            "a" = term!{fn_new_random()} => term!{fn_finished()} =>
                term!{
                    fn_encrypt12(fn_finished,fn_seq_0)
                }
        };
        assert_eq!(action3.precomputations.len(), 2);
        assert_eq!(action3.precomputations[0].label, Some("a".into()));
        assert_eq!(action3.precomputations[1].label, None);

        let action4 = input_action! {
            term!{fn_finished()}, "a" = term!{fn_new_random()} =>
                term!{
                    fn_encrypt12(fn_finished,fn_seq_0)
                }
        };
        assert_eq!(action4.precomputations.len(), 2);
        assert_eq!(action4.precomputations[0].label, None);
        assert_eq!(action4.precomputations[1].label, Some("a".into()));

        let action5 = input_action! {
            term!{fn_finished()}, "a" = term!{fn_new_random()} =>
                "b" = term!{fn_seq_0()} =>
                    term!{fn_seq_1()} =>
                        "c" = term!{fn_seq_0()} =>
                            term!{fn_seq_0()}, "d" = term!{fn_seq_0()}, "e" = term!{fn_seq_0()} =>
                                term!{
                                    fn_encrypt12(fn_finished,fn_seq_0)
                                }
        };
        assert_eq!(action5.precomputations.len(), 8);
        assert_eq!(action5.precomputations[0].label, None);
        assert_eq!(action5.precomputations[1].label, Some("a".into()));
        assert_eq!(action5.precomputations[2].label, Some("b".into()));
        assert_eq!(action5.precomputations[3].label, None);
        assert_eq!(action5.precomputations[4].label, Some("c".into()));
        assert_eq!(action5.precomputations[5].label, None);
        assert_eq!(action5.precomputations[6].label, Some("d".into()));
        assert_eq!(action5.precomputations[7].label, Some("e".into()));
    }

    /// A query over all the matches prints `*` where another prints its counter.
    #[test]
    fn query_display_shows_a_concatenation() {
        use crate::agent::AgentName;
        use crate::algebra::AnyMatcher;
        use crate::trace::{Query, Source};

        let query = |concatenate_all| Query::<AnyMatcher> {
            source: Some(Source::Agent(AgentName::first())),
            matcher: None,
            counter: 3,
            concatenate_all,
        };
        assert!(query(false).to_string().contains(", 3)"));
        let all = query(true).to_string();
        assert!(all.contains(", *)"), "{all}");
        assert!(!all.contains('3'), "{all}");
    }

    /// Each execution stores a precomputation's result together with a fresh clone of its
    /// recipe, and every clone draws new `unique_id`s for its variables and function symbols.
    /// Two runs of the same trace must still compare equal (the SSH determinism test compares
    /// whole contexts), while knowledge that differs in anything else must not.
    #[test]
    fn same_knowledge_ignores_the_ids_of_stored_recipes() {
        use crate::algebra::test_signature::{
            fn_client_extensions_new, Random, SessionID, TestProtocolTypes,
        };
        use crate::algebra::{AnyMatcher, DYTerm, Term};
        use crate::trace::{KnowledgeStore, RawKnowledge, Source, StepNumber};

        let recipe: Term<TestProtocolTypes> = term! { (!"a", 0)/Random };
        let function: Term<TestProtocolTypes> = term! { fn_client_extensions_new };
        let store = |label: &str| {
            let mut store = KnowledgeStore::<TestProtocolTypes>::new();
            store.add_raw_knowledge(
                Random,
                None,
                Source::Label(Some(label.into())),
                Some(recipe.clone()),
            );
            store
        };

        let (first, second) = (store("a"), store("a"));
        assert_ne!(
            format!("{first:?}"),
            format!("{second:?}"),
            "the two clones of the recipe have different variable ids"
        );
        assert!(first.same_knowledge(&second));
        assert_ne!(
            format!("{function:?}"),
            format!("{:?}", function.clone()),
            "the two clones of a function symbol have different ids"
        );
        let mut with_function = store("a");
        with_function.raw_knowledge[0].associated_term = Some(function.clone());
        let mut with_function_clone = store("a");
        with_function_clone.raw_knowledge[0].associated_term = Some(function.clone());
        assert!(with_function.same_knowledge(&with_function_clone));

        assert!(!first.same_knowledge(&store("b")), "a different source");
        assert!(
            !first.same_knowledge(&KnowledgeStore::new()),
            "a different length"
        );
        let with = |change: fn(&mut RawKnowledge<TestProtocolTypes>)| {
            let mut changed = store("a");
            change(&mut changed.raw_knowledge[0]);
            changed
        };
        assert!(
            !first.same_knowledge(&with(|k| k.step = Some(StepNumber { trace: 0, step: 1 }))),
            "a different step"
        );
        assert!(
            !first.same_knowledge(&with(|k| k.matcher = Some(AnyMatcher))),
            "a different matcher"
        );
        assert!(
            !first.same_knowledge(&with(|k| k.associated_term = None)),
            "a different recipe"
        );
        assert!(
            !first.same_knowledge(&with(|k| k.data = Box::new(SessionID))),
            "different data"
        );
    }
}

#[cfg(test)]
pub(crate) mod sub_traces {
    use crate::agent::AgentName;
    use crate::algebra::test_signature::{fn_seq_0, TestTrace};
    use crate::term;
    use crate::trace::{Action, InputAction, Step, StepNumber, Trace};

    /// A trace of `steps` input steps (each `fn_seq_0`) with the given prior traces.
    pub(crate) fn trace_with(steps: usize, prior_traces: Vec<TestTrace>) -> TestTrace {
        Trace {
            descriptors: vec![],
            steps: (0..steps)
                .map(|_| Step {
                    agent: AgentName::first(),
                    action: Action::Input(InputAction {
                        precomputations: vec![],
                        recipe: term! { fn_seq_0 },
                    }),
                })
                .collect(),
            prior_traces,
            metadata_trace: Default::default(),
        }
    }

    /// `main` (4 steps) has the prior traces `p0` (2 steps, itself with the prior trace `q`, 1
    /// step) and `p1` (3 steps): they execute as q, p0, p1, main.
    pub(crate) fn nested_trace() -> TestTrace {
        trace_with(
            4,
            vec![
                trace_with(2, vec![trace_with(1, vec![])]),
                trace_with(3, vec![]),
            ],
        )
    }

    #[test]
    fn sub_traces_are_numbered_in_execution_order() {
        let main = nested_trace();
        let q = &main.prior_traces[0].prior_traces[0];
        let p0 = &main.prior_traces[0];
        let p1 = &main.prior_traces[1];

        let sub_traces = main.sub_traces();
        let expected: Vec<&TestTrace> = vec![q, p0, p1, &main];
        assert_eq!(sub_traces.len(), 4);
        for (number, (got, want)) in sub_traces.iter().zip(&expected).enumerate() {
            assert!(std::ptr::eq(*got, *want), "sub-trace {number}");
            assert!(
                std::ptr::eq(main.sub_trace(number).unwrap(), *want),
                "sub_trace({number})"
            );
        }
        assert!(main.sub_trace(4).is_none());
        assert_eq!(main.sub_trace_count(), 4);
        assert_eq!(main.main_trace_number(), 3);
        assert_eq!(main.main_step_number(2), StepNumber::new(3, 2));
        assert_eq!(main.total_steps(), 1 + 2 + 3 + 4);

        // a trace without prior trace is its only sub-trace, numbered 0
        let alone = trace_with(2, vec![]);
        assert_eq!(alone.main_trace_number(), 0);
        assert!(std::ptr::eq(alone.sub_trace(0).unwrap(), &alone));
    }

    #[test]
    fn numbered_steps_follow_the_execution() {
        let main = nested_trace();
        let numbers: Vec<StepNumber> = main.numbered_steps().map(|(n, _)| n).collect();
        let expected: Vec<StepNumber> = [(0, 0), (1, 0), (1, 1), (2, 0), (2, 1), (2, 2)]
            .into_iter()
            .chain((0..4).map(|step| (3, step)))
            .map(|(trace, step)| StepNumber::new(trace, step))
            .collect();
        assert_eq!(numbers, expected);
        assert!(
            numbers.windows(2).all(|w| w[0] < w[1]),
            "ordered as executed"
        );

        for (number, step) in main.numbered_steps() {
            assert!(std::ptr::eq(main.step(&number).unwrap(), step));
        }
        assert!(main.step(&StepNumber::new(0, 1)).is_none());
        assert!(main.step(&StepNumber::new(4, 0)).is_none());

        let mut main = main;
        assert_eq!(main.all_steps_mut().len(), 10);
        // a step reached by number is the one `sub_trace_mut` reaches
        main.step_mut(&StepNumber::new(2, 1)).unwrap().agent = AgentName::first().next();
        assert_eq!(
            main.sub_trace_mut(2).unwrap().steps[1].agent,
            AgentName::first().next()
        );
        assert_eq!(
            main.prior_traces[1].steps[1].agent,
            AgentName::first().next()
        );
    }

    /// A focus on a term of a prior trace survives the serialization of the trace.
    #[test]
    fn a_trace_with_a_focus_in_a_prior_trace_round_trips() {
        let mut trace = nested_trace();
        let focus = (StepNumber::new(1, 1), vec![]);
        trace.set_focus(focus.clone());
        let read = TestTrace::deserialize_postcard(&trace.serialize_postcard().unwrap()).unwrap();
        assert_eq!(read.get_focus(), Some(&focus));
        assert_eq!(read.sub_trace_count(), trace.sub_trace_count());
        assert_eq!(read.total_steps(), trace.total_steps());
    }
}

/// Which agent [`Trace::spawn_agents`] gives to each descriptor.
#[cfg(test)]
mod spawn_tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use super::*;
    use crate::agent::{AgentDescriptor, AgentName};
    use crate::algebra::test_signature::{
        TestClaim, TestOpaqueMessageFlight, TestPUTConfig, TestProtocolBehavior, TestProtocolTypes,
    };
    use crate::claims::GlobalClaimList;
    use crate::put::{Put, PutDescriptor, PutOptions};
    use crate::put_registry::{Factory, PutRegistry};
    use crate::stream::Stream;

    /// A PUT that knows the order in which it was created.
    struct NumberedPut {
        serial: usize,
        descriptor: AgentDescriptor<TestPUTConfig>,
    }

    impl Stream<TestProtocolBehavior> for NumberedPut {
        fn add_to_inbound(&mut self, _message: &crate::algebra::ConcreteMessage) {}

        fn take_message_from_outbound(
            &mut self,
            _output_flight: &mut Option<TestOpaqueMessageFlight>,
        ) -> Result<(), Error> {
            Ok(())
        }
    }

    impl Put<TestProtocolBehavior> for NumberedPut {
        fn progress(&mut self) -> Result<(), Error> {
            Ok(())
        }

        fn reset(&mut self, new_name: AgentName) -> Result<(), Error> {
            self.descriptor.name = new_name;
            Ok(())
        }

        fn descriptor(&self) -> &AgentDescriptor<TestPUTConfig> {
            &self.descriptor
        }

        fn describe_state(&self) -> String {
            self.serial.to_string()
        }

        fn is_state_successful(&self) -> bool {
            true
        }

        fn shutdown(&mut self) -> String {
            String::new()
        }

        fn version() -> String {
            String::new()
        }
    }

    #[derive(Clone)]
    struct NumberedFactory(Arc<AtomicUsize>);

    impl Factory<TestProtocolBehavior> for NumberedFactory {
        fn create(
            &self,
            descriptor: &AgentDescriptor<TestPUTConfig>,
            _claims: &GlobalClaimList<TestClaim>,
            _options: &PutOptions,
        ) -> Result<Box<dyn Put<TestProtocolBehavior>>, Error> {
            Ok(Box::new(NumberedPut {
                serial: self.0.fetch_add(1, Ordering::SeqCst),
                descriptor: descriptor.clone(),
            }))
        }

        fn name(&self) -> String {
            "numbered".into()
        }

        fn versions(&self) -> Vec<(String, String)> {
            vec![]
        }

        fn supports(&self, _capability: &str) -> bool {
            false
        }

        fn clone_factory(&self) -> Box<dyn Factory<TestProtocolBehavior>> {
            Box::new(self.clone())
        }
    }

    fn context() -> TraceContext<TestProtocolBehavior> {
        let registry = PutRegistry::<TestProtocolBehavior>::new(
            [(
                "numbered",
                Box::new(NumberedFactory(Arc::new(AtomicUsize::new(0))))
                    as Box<dyn Factory<TestProtocolBehavior>>,
            )],
            PutDescriptor::new("numbered", PutOptions::empty()),
        );
        TraceContext::new(Spawner::new(registry))
    }

    fn descriptor(name: u8, config: TestPUTConfig) -> AgentDescriptor<TestPUTConfig> {
        let mut agent = AgentName::first();
        for _ in 0..name {
            agent = agent.next();
        }
        AgentDescriptor::from_config(agent, config)
    }

    fn trace(descriptors: Vec<AgentDescriptor<TestPUTConfig>>) -> Trace<TestProtocolTypes> {
        Trace {
            descriptors,
            steps: vec![],
            prior_traces: vec![],
            metadata_trace: MetadataTrace::default(),
        }
    }

    /// The creation number of the agent named `name`.
    fn serial(ctx: &TraceContext<TestProtocolBehavior>, name: u8) -> String {
        ctx.find_agent(descriptor(name, TestPUTConfig::default()).name)
            .unwrap()
            .describe_state()
    }

    fn reusing() -> TestPUTConfig {
        TestPUTConfig {
            reuse: true,
            ..TestPUTConfig::default()
        }
    }

    /// Two descriptors of a later trace reusable with one earlier agent: the first takes it over,
    /// the second gets a new agent (before, both renamed the same agent and the first name was
    /// lost).
    #[test_log::test]
    fn an_agent_is_taken_over_once() {
        let mut ctx = context();
        trace(vec![descriptor(0, reusing())])
            .spawn_agents(&mut ctx)
            .unwrap();
        trace(vec![descriptor(1, reusing()), descriptor(2, reusing())])
            .spawn_agents(&mut ctx)
            .unwrap();
        assert_eq!(serial(&ctx, 1), "0");
        assert_eq!(serial(&ctx, 2), "1");
        assert_eq!(ctx.agents.len(), 2);
    }

    /// A descriptor whose configuration forbids reuse gets a new agent, which replaces the earlier
    /// agent of the same name (before, the earlier one shadowed it).
    #[test_log::test]
    fn a_new_agent_replaces_its_namesake() {
        let mut ctx = context();
        trace(vec![descriptor(0, reusing())])
            .spawn_agents(&mut ctx)
            .unwrap();
        trace(vec![descriptor(0, TestPUTConfig::default())])
            .spawn_agents(&mut ctx)
            .unwrap();
        assert_eq!(serial(&ctx, 0), "1");
        assert_eq!(ctx.agents.len(), 1);
    }

    /// An agent is taken over only by a descriptor it is reusable with; the agent takes the
    /// descriptor's configuration; an earlier agent renamed by a take-over replaces its namesake.
    #[test_log::test]
    fn reuse_follows_the_configuration() {
        let mut ctx = context();
        let flagged = TestPUTConfig {
            flag: true,
            ..reusing()
        };
        trace(vec![
            descriptor(0, reusing()),
            descriptor(1, flagged.clone()),
        ])
        .spawn_agents(&mut ctx)
        .unwrap();
        // agent 1 (flagged) is taken over by name 0: the earlier agent 0 is removed
        trace(vec![descriptor(0, flagged.clone())])
            .spawn_agents(&mut ctx)
            .unwrap();
        assert_eq!(serial(&ctx, 0), "1");
        assert_eq!(ctx.agents.len(), 1);
        // a configuration no agent is reusable with: a new agent
        trace(vec![descriptor(0, reusing())])
            .spawn_agents(&mut ctx)
            .unwrap();
        assert_eq!(serial(&ctx, 0), "2");
        let mut again = flagged;
        again.seqs = Some(vec![3]);
        trace(vec![descriptor(0, again.clone())])
            .spawn_agents(&mut ctx)
            .unwrap();
        let agent = ctx.find_agent(descriptor(0, again.clone()).name).unwrap();
        assert_eq!(agent.describe_state(), "3");
        // a take-over: the agent holds the descriptor's configuration
        let over = TestPUTConfig {
            reuse: true,
            ..again.clone()
        };
        trace(vec![descriptor(5, over.clone())])
            .spawn_agents(&mut ctx)
            .unwrap();
        assert_eq!(serial(&ctx, 5), "3");
        assert!(ctx
            .find_agent(descriptor(5, over.clone()).name)
            .unwrap()
            .is_reusable_with(&descriptor(5, over)));
    }
}
