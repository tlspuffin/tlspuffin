use std::any::{Any, TypeId};
use std::fmt::{Debug, Display};
use std::hash::Hash;

use comparable::Comparable;
use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::agent::{AgentDescriptor, ProtocolDescriptorConfig};
use crate::algebra::signature::Signature;
use crate::algebra::{Matcher, TermType};
use crate::claims::{Claim, SecurityViolationPolicy};
use crate::codec;
use crate::differential::TraceDifference;
use crate::error::Error;
use crate::fuzzer::term_zoo;
use crate::fuzzer::utils::TermConstraints;
use crate::put::PutDescriptor;
use crate::put_registry::{Factory, PutRegistry};
use crate::trace::{Action, Knowledge, Source, StepNumber, Trace};

pub trait AsAny {
    fn as_any(&self) -> &dyn Any;
}

impl<T: 'static> AsAny for T {
    fn as_any(&self) -> &dyn Any {
        self
    }
}

pub trait CompareKnowledge<PT> {
    /// Compare an `EvaluatedTerm<PT>` with another `EvaluatedTerm<PT>` and add identified
    /// difference to `diff`. If both types are different, it creates a
    /// `KnowledgeDiff::DifferentTypes` differences if both types are the same, the objects are
    /// compared recursively using `Compare` crate and their differences as registered as
    /// `KnowledgeDiff::InnerDifference`
    fn find_differences(
        &self,
        other: &dyn EvaluatedTerm<PT>,
        diffs: &mut Vec<TraceDifference>,
        knowledge_num: usize,
        self_source: &Source,
        other_source: &Source,
    );
}

impl<T, PT: ProtocolTypes> CompareKnowledge<PT> for T
where
    T: Clone + Debug + 'static + Comparable,
{
    fn find_differences(
        &self,
        other: &dyn EvaluatedTerm<PT>,
        diffs: &mut Vec<TraceDifference>,
        knowledge_num: usize,
        self_source: &Source,
        other_source: &Source,
    ) {
        match other.as_any().downcast_ref::<T>() {
            Some(casted_other) => {
                // For later
                if let comparable::Changed::Changed(changes) = self.comparison(casted_other) {
                    diffs.push(TraceDifference::Knowledges(
                        crate::differential::KnowledgeDiff::InnerDifference {
                            index: knowledge_num,
                            type_name: other.type_name().into(),
                            diff: format!("{:?}", changes),
                            source: self_source.to_owned(),
                        },
                    ))
                }
            }
            None => diffs.push(TraceDifference::Knowledges(
                crate::differential::KnowledgeDiff::DifferentTypes {
                    index: knowledge_num,
                    first_type: std::any::type_name::<Self>().into(),
                    second_type: other.type_name().into(),
                    first_source: self_source.to_owned(),
                    second_source: other_source.to_owned(),
                },
            )),
        };
    }
}

/// Fill `knowledges` with new knowledge gathered form the type implementing EvaluatedTerm
/// by recursively calling extract_knowledge on all contained element
/// Knowledges can be extracted from using `extract_knowledge`
pub trait Extractable<PT: ProtocolTypes>: std::fmt::Debug + AsAny
where
    Self: 'static,
{
    /// Fill `knowledges` with new knowledge gathered form the type implementing `EvaluatedTerm`
    /// by recursively calling `extract_knowledge` on all contained element
    /// This will put source as the source of all the produced knowledge, matcher is also passed
    /// recursively but might be overwritten by a type with a more specific matcher
    fn extract_knowledge<'a>(
        &'a self,
        knowledges: &mut Vec<Knowledge<'a, PT>>,
        matcher: Option<PT::Matcher>,
        source: &'a Source,
    ) -> Result<(), Error>;
}

/// Implement Extractable for all Vec of types implementing Extractable
impl<PT: ProtocolTypes, T: EvaluatedTerm<PT> + Clone + codec::Codec + Comparable + 'static>
    Extractable<PT> for Vec<T>
where
    Vec<T>: codec::Codec + Comparable,
{
    fn extract_knowledge<'a>(
        &'a self,
        knowledges: &mut Vec<Knowledge<'a, PT>>,
        matcher: Option<<PT as ProtocolTypes>::Matcher>,
        source: &'a Source,
    ) -> Result<(), Error> {
        knowledges.push(Knowledge {
            source,
            matcher: matcher.clone(),
            data: self,
        });

        for k in self {
            k.extract_knowledge(knowledges, matcher.clone(), source)?;
        }
        Ok(())
    }
}

/// Implement Extractable for all Option of types implementing Extractable
impl<PT: ProtocolTypes, T: Extractable<PT> + Clone + Comparable + 'static> Extractable<PT>
    for Option<T>
where
    Option<T>: codec::Codec,
{
    fn extract_knowledge<'a>(
        &'a self,
        knowledges: &mut Vec<Knowledge<'a, PT>>,
        matcher: Option<<PT as ProtocolTypes>::Matcher>,
        source: &'a Source,
    ) -> Result<(), Error> {
        knowledges.push(Knowledge {
            source,
            matcher: matcher.clone(),
            data: self,
        });

        if let Some(x) = self {
            x.extract_knowledge(knowledges, matcher, source)?
        }
        Ok(())
    }
}

/// `EvaluatedTerm`: have both Codec and a way to extract knowledge out of a Message/OpaqueMessage
/// or any type that might be used in a precomputation
pub trait EvaluatedTerm<PT: ProtocolTypes>:
    codec::CodecP + Extractable<PT> + CompareKnowledge<PT> + Debug + AsAny + 'static
where
    Self: 'static,
{
    fn type_id(&self) -> TypeId {
        Any::type_id(self)
    }

    fn type_name(&self) -> &'static str {
        std::any::type_name::<Self>()
    }

    fn boxed(&self) -> Box<dyn EvaluatedTerm<PT>>;
}

impl<T, PT: ProtocolTypes> EvaluatedTerm<PT> for T
where
    T: codec::CodecP + Extractable<PT> + CompareKnowledge<PT> + 'static + Clone,
{
    fn boxed(&self) -> Box<dyn EvaluatedTerm<PT>> {
        Box::new(self.clone())
    }
}

/// Store a message flight, a vec of all the messages sent by the PUT between two steps
pub trait ProtocolMessageFlight<
    PT: ProtocolTypes,
    M: ProtocolMessage<PT, O>,
    O: OpaqueProtocolMessage<PT>,
    OF: OpaqueProtocolMessageFlight<PT, O>,
>: Clone + Debug + From<M> + TryFrom<OF> + Into<OF> + EvaluatedTerm<PT>
{
    fn new() -> Self;
    fn push(&mut self, msg: M);
    fn debug(&self, info: &str);
}

/// Store a flight of opaque messages, a vec of all the messages sent by the PUT between two steps
// We require codec::Codec to be able to read a bitstring and produce an owned
// `OpaqueProtocolMessageFlight<PT>` so we use the `Sized` version of `Codec`
pub trait OpaqueProtocolMessageFlight<PT: ProtocolTypes, O: OpaqueProtocolMessage<PT>>:
    Clone + Debug + codec::Codec + From<O> + EvaluatedTerm<PT>
{
    fn new() -> Self;
    fn debug(&self, info: &str);
    fn push(&mut self, msg: O);
}

/// A structured message. This type defines how all possible messages of a protocol.
/// Usually this is implemented using an `enum`.
pub trait ProtocolMessage<PT: ProtocolTypes, O: OpaqueProtocolMessage<PT>>:
    Clone + Debug + EvaluatedTerm<PT>
{
    fn create_opaque(&self) -> O;
    fn debug(&self, info: &str);
}

/// A non-structured version of [`ProtocolMessage`]. This can be used for example for encrypted
/// messages which do not have a structure.
pub trait OpaqueProtocolMessage<PT: ProtocolTypes>: Clone + Debug + EvaluatedTerm<PT> {
    fn debug(&self, info: &str);
}

/// Deframes a stream of bytes into distinct [`OpaqueProtocolMessages`](OpaqueProtocolMessage).
///
/// A deframer is usually state-ful. This means it produces as many messages from the input bytes
/// and stores them.
pub trait ProtocolMessageDeframer<PT: ProtocolTypes> {
    type OpaqueProtocolMessage: OpaqueProtocolMessage<PT>;

    fn pop_frame(&mut self) -> Option<Self::OpaqueProtocolMessage>;
    fn read(&mut self, rd: &mut dyn std::io::Read) -> std::io::Result<usize>;
}

/// Defines the types used to manipulate and concretize Terms
pub trait ProtocolTypes:
    'static + Clone + PartialEq + Eq + Hash + Display + Debug + Serialize + DeserializeOwned
{
    type Matcher: Matcher;
    type PUTConfig: ProtocolDescriptorConfig;

    /// Get the signature that is used in the protocol
    fn signature() -> &'static Signature<Self>;

    /// Allowed Knowlege's TypeIds when comparing knowledges stores
    fn differential_fuzzing_whitelist() -> Option<Vec<TypeId>>;

    /// Claims' TypeIds to blacklist when comparing knowledges stores
    fn differential_fuzzing_claims_blacklist() -> Option<Vec<TypeId>>;

    /// Terms to evaluate and compare during differential fuzzing
    /// eg. decryption recipes
    fn differential_fuzzing_terms_to_eval(
        agents: &Vec<AgentDescriptor<Self::PUTConfig>>,
    ) -> Vec<crate::algebra::Term<Self>>;

    /// Replace trace's agent protocol config with a set of parameters
    /// that should be supported by all PUTs
    fn differential_fuzzing_uniformise_put_config(trace: Trace<Self>) -> Trace<Self>;

    /// Check whether a difference should be kept
    /// Use this to remove specific false positive without altering the capabilities of the
    /// differential fuzzer
    /// Return `true` to keep the difference
    fn differential_fuzzing_filter_diff(diff: &TraceDifference) -> bool;

    /// Filter a whole trace's difference set with full context — all status,
    /// security-claim and knowledge differences together — returning the ones to
    /// keep. Unlike the per-difference [`Self::differential_fuzzing_filter_diff`],
    /// this sees the diffs as a SET, so a protocol can shadow a documented-benign
    /// CLASS context-awarely: e.g. drop a banner-strictness *status* diff together
    /// with the transcript-presence *knowledge* diff it induces, without a blanket
    /// (and unsafe) knowledge whitelist.
    ///
    /// Default: apply the per-difference filter, so a protocol that does not
    /// override this is unchanged.
    fn differential_fuzzing_filter_diffs(diffs: Vec<TraceDifference>) -> Vec<TraceDifference> {
        diffs
            .into_iter()
            .filter(Self::differential_fuzzing_filter_diff)
            .collect()
    }

    /// Whole-trace preprocessing hook, applied once at the core execution entry
    /// ([`Trace::execute_until_step_wrap`](crate::trace::Trace::execute_until_step_wrap)) on
    /// EVERY execution — the fuzz loop and the CLI replay commands
    /// (`execute` / `differential-execute` / `display-execute`) alike — so that a
    /// trace discovered during fuzzing reproduces IDENTICALLY when replayed for
    /// inspection.
    ///
    /// It is deliberately hooked at the core (not, like
    /// [`Self::differential_fuzzing_uniformise_put_config`], at the differential
    /// harness / CLI call sites): every execution funnels through
    /// `execute_until_step_wrap`, so a single hook there covers all of them and
    /// guarantees discovery ≡ replay, and it also applies to single-PUT execution
    /// which the differential-only uniformise call sites would miss.
    ///
    /// The signature is zero-cost by default: returning `None` means "use the trace
    /// unchanged, do not clone", so protocols that do not need it (e.g. TLS) — and
    /// the hot single-PUT fuzzing loop — pay only a borrow. A protocol that needs a
    /// per-execution rewrite returns `Some(rewritten)`, a THROWAWAY copy fed to this
    /// one execution while the canonical stored testcase stays pristine. This is why
    /// the hook takes `&Trace` and returns `Option<Trace>` rather than `&mut Trace`:
    /// mutating the stored testcase in place would be both unavailable (the trace is
    /// a shared borrow at the execute entry) and semantically wrong (it would bake a
    /// per-execution derivation into the seed).
    ///
    /// The rewrite MUST preserve the step count (only rewrite recipe sub-terms),
    /// because `execute_until_step_wrap`'s `stop_at_step` indexes the same step list.
    /// It MUST also keep the path of every sub-term: `MakeMessage` and `ReadMessage` pick
    /// a path in the stored trace and evaluate the term at that path in the rewritten one.
    ///
    /// sshpuffin uses it to renumber AES-GCM packet counters: a seed authors its
    /// c2s `fn_encrypt_packet_aesgcm` calls with a sentinel counter atom, and this
    /// pass rewrites each to its true wire position, so step-deleting/reordering
    /// mutations (which shift wire positions) keep GCM nonces valid.
    fn preprocess_trace(_trace: &Trace<Self>) -> Option<Trace<Self>> {
        None
    }
}

/// A function producing the seeds of one named corpus for a single PUT factory.
///
/// It returns the `(trace, name)` seeds that the given PUT supports (a PUT that
/// lacks the capabilities a seed needs should simply omit it). Registered per
/// protocol through [`ProtocolBehavior::corpus_registry`].
pub type CorpusBuilder<PB> =
    fn(&dyn Factory<PB>) -> Vec<(Trace<<PB as ProtocolBehavior>::ProtocolTypes>, &'static str)>;

/// Name of the pseudo-corpus that expands to every corpus registered for the
/// protocol (see [`build_corpus`]).
pub const ALL_CORPORA: &str = "all";

/// Build the seeds for the requested `corpus_list`, restricted to the
/// intersection of what every PUT in `puts` supports.
///
/// Each named corpus is produced per PUT via its [`CorpusBuilder`]; a seed is
/// kept only if it is present for *every* requested PUT (matched by name). When
/// the same seed name appears in more than one requested corpus, the first
/// occurrence (in `corpus_list` order) wins. Traces are PUT-independent, so the
/// trace built for the first PUT is used. [`ALL_CORPORA`] (`"all"`) expands to
/// every corpus registered via [`ProtocolBehavior::corpus_registry`], in
/// registry order.
pub fn build_corpus<PB: ProtocolBehavior>(
    put_registry: &PutRegistry<PB>,
    puts: &[PutDescriptor],
    corpus_list: &[String],
) -> Vec<(Trace<PB::ProtocolTypes>, &'static str)> {
    build_corpus_with(&PB::corpus_registry(), put_registry, puts, corpus_list)
}

/// First input step of `trace` or of its prior traces whose recipe reaches
/// `max_result_term_size` nodes, as `(step, size)`.
fn oversized_step<PT: ProtocolTypes>(
    trace: &Trace<PT>,
    max_result_term_size: usize,
) -> Option<(StepNumber, usize)> {
    trace
        .numbered_steps()
        .find_map(|(i, step)| match &step.action {
            Action::Input(input) => {
                let size = input.recipe.size();
                (size >= max_result_term_size).then_some((i, size))
            }
            Action::Output(_) => None,
        })
}

/// Core of [`build_corpus`], parameterized on the corpus `builders` so the
/// selection/intersection/dedup logic can be unit-tested with synthetic
/// corpuses independently of any concrete [`ProtocolBehavior::corpus_registry`].
fn build_corpus_with<PB: ProtocolBehavior>(
    builders: &[(&'static str, CorpusBuilder<PB>)],
    put_registry: &PutRegistry<PB>,
    puts: &[PutDescriptor],
    corpus_list: &[String],
) -> Vec<(Trace<PB::ProtocolTypes>, &'static str)> {
    let factories: Vec<&dyn Factory<PB>> = puts
        .iter()
        .map(|put| {
            put_registry
                .find_by_id(&put.factory)
                .unwrap_or_else(|| panic!("PUT {} not found in registry", put.factory))
        })
        .collect();

    let expanded_corpus_list: Vec<&str> = corpus_list
        .iter()
        .flat_map(|name| {
            if name == ALL_CORPORA {
                builders.iter().map(|(n, _)| *n).collect::<Vec<_>>()
            } else {
                vec![name.as_str()]
            }
        })
        .collect();

    let max_result_term_size = TermConstraints::default().max_result_term_size;
    let mut seen = std::collections::HashSet::new();
    let mut corpus = Vec::new();
    for name in expanded_corpus_list {
        let Some(builder) = builders.iter().find(|(n, _)| *n == name).map(|(_, b)| *b) else {
            log::warn!("unknown corpus '{name}', skipping");
            continue;
        };

        let per_put: Vec<_> = factories.iter().map(|factory| builder(*factory)).collect();
        let Some((first, rest)) = per_put.split_first() else {
            continue; // no PUTs selected
        };
        for (trace, seed_name) in first {
            let supported_by_all = rest
                .iter()
                .all(|seeds| seeds.iter().any(|(_, n)| n == seed_name));
            if supported_by_all && seen.insert(*seed_name) {
                if let Some((step, size)) = oversized_step(trace, max_result_term_size) {
                    // Warn that we are generating a seed that has a step that exceeds the max term
                    // size
                    log::warn!(
                        "seed '{seed_name}' is above the max term size: the {step} has {size} \
                         nodes (max_result_term_size = {max_result_term_size})"
                    );
                }
                corpus.push((trace.clone(), *seed_name));
            }
        }
    }
    corpus
}

/// Defines the protocol which is being tested.
///
/// The fuzzer is generally abstract over the used protocol. We assume that protocols have
/// [opaque messages](ProtocolBehavior::OpaqueProtocolMessage), [structured
/// messages](ProtocolBehavior::ProtocolMessage), and a way to [deframe](ProtocolMessageDeframer) an
/// arbitrary stream of bytes into messages.
///
/// Also the library allows the definition of a type for [claims](Claim) and a
/// (security policy)[`SecurityViolationPolicy`] over
/// sequences of them. Finally, there is a [matcher](Matcher) which allows traces to include
/// queries for [knowledge](crate::trace::Knowledge).
pub trait ProtocolBehavior: 'static {
    type ProtocolTypes: ProtocolTypes;
    type Claim: Claim<PT = Self::ProtocolTypes>;
    type SecurityViolationPolicy: SecurityViolationPolicy<C = Self::Claim>;
    type ProtocolMessage: ProtocolMessage<Self::ProtocolTypes, Self::OpaqueProtocolMessage>;
    type OpaqueProtocolMessage: OpaqueProtocolMessage<Self::ProtocolTypes>;
    type ProtocolMessageFlight: ProtocolMessageFlight<
        Self::ProtocolTypes,
        Self::ProtocolMessage,
        Self::OpaqueProtocolMessage,
        Self::OpaqueProtocolMessageFlight,
    >;
    type OpaqueProtocolMessageFlight: OpaqueProtocolMessageFlight<Self::ProtocolTypes, Self::OpaqueProtocolMessage>
        + From<Self::ProtocolMessageFlight>;

    /// Budgets the term zoo generates with, see [`crate::fuzzer::term_zoo`]. The defaults are the
    /// values tuned for tlspuffin; what they depend on is a property of the protocol, so every
    /// protocol is expected to revisit them.
    const ZOO_MAX_DEPTH: u16 = term_zoo::DEFAULT_MAX_DEPTH;
    const ZOO_MAX_SIZE: usize = term_zoo::DEFAULT_MAX_SIZE;
    const ZOO_MAX_TRIES: usize = term_zoo::DEFAULT_MAX_TRIES;

    /// Whether the leak oracle judges the executions of this protocol's traces
    /// ([`crate::fuzzer::sanitizer::lsan`]): with the ASan runtime and `detect_leaks=1`, memory a
    /// trace allocated and lost is an objective. Off by default: a protocol turns it on once the
    /// seeds of its PUTs are known not to leak.
    const LEAK_ORACLE: bool = false;

    /// Named corpus builders offered by this protocol.
    ///
    /// Each entry maps a corpus name (as accepted by the `seed --corpus` CLI
    /// flag) to a [`CorpusBuilder`] producing that corpus' seeds for a single
    /// PUT. Registering a new corpus is a matter of adding one line here. The
    /// list is ordered; the default is no corpus at all.
    fn corpus_registry() -> Vec<(&'static str, CorpusBuilder<Self>)> {
        vec![]
    }

    /// Downcast from `Box<dyn Any>` and encode as bitstring any message as per the PB's internal
    /// structure
    fn any_get_encoding(message: &dyn EvaluatedTerm<Self::ProtocolTypes>) -> Vec<u8> {
        /// Use the `codecP::get_encoding` method to encode any `EvaluatedTerm<PT>`
        codec::CodecP::get_encoding(message)
    }

    /// Try to read a bitstring and interpret it as the `TypeShape`, which is the type of a message
    /// as per the PB's internal structure This is expected to fail for many types of messages!
    fn try_read_bytes(
        bitstring: &[u8],
        ty: TypeId,
    ) -> Result<Box<dyn EvaluatedTerm<Self::ProtocolTypes>>, Error>;
}

impl<T: ProtocolTypes> Extractable<T> for () {
    fn extract_knowledge<'a>(
        &'a self,
        _knowledges: &mut Vec<Knowledge<'a, T>>,
        _matcher: Option<<T as ProtocolTypes>::Matcher>,
        _source: &'a Source,
    ) -> Result<(), Error> {
        Ok(())
    }
}

impl codec::CodecP for () {
    fn encode(&self, _bytes: &mut Vec<u8>) {}

    fn read(&mut self, _r: &mut codec::Reader) -> Result<(), Error> {
        Ok(())
    }
}

// -- Macros --
#[macro_export]
macro_rules! dummy_extract_knowledge {
    ($protocol_type:ty, $extract_type:ty) => {
        impl Extractable<$protocol_type> for $extract_type {
            fn extract_knowledge<'a>(
                &'a self,
                _knowledges: &mut Vec<Knowledge<'a, $protocol_type>>,
                _matcher: Option<<$protocol_type as ProtocolTypes>::Matcher>,
                _source: &'a Source,
            ) -> Result<(), Error> {
                log::warn!(
                    "Trying to extract a dummy type: {}",
                    stringify!($extract_type)
                );
                Ok(())
            }
        }
    };
}

#[macro_export]
macro_rules! dummy_codec {
    ($protocol_type:ty, $extract_type:ty) => {
        impl codec::CodecP for $extract_type {
            fn encode(&self, _bytes: &mut Vec<u8>) {
                log::warn!(
                    "Trying to encode a dummy type: {}",
                    stringify!($extract_type)
                );
            }

            fn read(&mut self, _r: &mut codec::Reader) -> Result<(), Error> {
                log::warn!("Trying to read a dummy type: {}", stringify!($extract_type));
                Ok(())
            }
        }
    };
}

#[macro_export]
macro_rules! dummy_extract_knowledge_codec {
    ($protocol_type:ty, $extract_type:ty) => {
        dummy_extract_knowledge!($protocol_type, $extract_type);
        dummy_codec!($protocol_type, $extract_type);
    };
}

#[macro_export]
macro_rules! atom_extract_knowledge {
    ($protocol_type:ty, $extract_type:ty) => {
        impl Extractable<$protocol_type> for $extract_type {
            fn extract_knowledge<'a>(
                &'a self,
                knowledges: &mut Vec<Knowledge<'a, $protocol_type>>,
                matcher: Option<<$protocol_type as ProtocolTypes>::Matcher>,
                source: &'a Source,
            ) -> Result<(), Error> {
                log::trace!("Extract atom: {}", stringify!($extract_type));
                knowledges.push(Knowledge {
                    source,
                    matcher,
                    data: self,
                });
                Ok(())
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::AgentDescriptor;
    use crate::algebra::test_signature::{TestProtocolBehavior, TestProtocolTypes};
    use crate::claims::GlobalClaimList;
    use crate::error::Error;
    use crate::put::{Put, PutOptions};
    use crate::put_registry::Factory;

    /// A minimal factory whose `supports()` answers come from a fixed capability
    /// list, so tests can vary which seeds each PUT supports.
    struct CapFactory {
        name: String,
        capabilities: Vec<&'static str>,
    }

    impl Factory<TestProtocolBehavior> for CapFactory {
        fn create(
            &self,
            _agent_descriptor: &AgentDescriptor<<TestProtocolTypes as ProtocolTypes>::PUTConfig>,
            _claims: &GlobalClaimList<<TestProtocolBehavior as ProtocolBehavior>::Claim>,
            _options: &PutOptions,
        ) -> Result<Box<dyn Put<TestProtocolBehavior>>, Error> {
            panic!("CapFactory cannot create a PUT")
        }

        fn name(&self) -> String {
            self.name.clone()
        }

        fn versions(&self) -> Vec<(String, String)> {
            vec![]
        }

        fn supports(&self, capability: &str) -> bool {
            self.capabilities.iter().any(|c| *c == capability)
        }

        fn clone_factory(&self) -> Box<dyn Factory<TestProtocolBehavior>> {
            Box::new(CapFactory {
                name: self.name.clone(),
                capabilities: self.capabilities.clone(),
            })
        }
    }

    /// Corpus "alpha": always yields `common_seed`, plus `alpha_seed` when the
    /// PUT supports the `cap_alpha` capability.
    fn corpus_alpha(
        put: &dyn Factory<TestProtocolBehavior>,
    ) -> Vec<(Trace<TestProtocolTypes>, &'static str)> {
        let mut seeds = vec![(Trace::default(), "common_seed")];
        if put.supports("cap_alpha") {
            seeds.push((Trace::default(), "alpha_seed"));
        }
        seeds
    }

    /// Corpus "beta": yields `common_seed` (same name as alpha) and `beta_seed`.
    fn corpus_beta(
        _put: &dyn Factory<TestProtocolBehavior>,
    ) -> Vec<(Trace<TestProtocolTypes>, &'static str)> {
        vec![
            (Trace::default(), "common_seed"),
            (Trace::default(), "beta_seed"),
        ]
    }

    const BUILDERS: &[(&str, CorpusBuilder<TestProtocolBehavior>)] = &[
        ("alpha", corpus_alpha as CorpusBuilder<TestProtocolBehavior>),
        ("beta", corpus_beta as CorpusBuilder<TestProtocolBehavior>),
    ];

    fn registry(factories: Vec<CapFactory>) -> PutRegistry<TestProtocolBehavior> {
        let default = factories[0].name.clone();
        let puts: Vec<(String, Box<dyn Factory<TestProtocolBehavior>>)> = factories
            .into_iter()
            .map(|f| {
                (
                    f.name.clone(),
                    Box::new(f) as Box<dyn Factory<TestProtocolBehavior>>,
                )
            })
            .collect();
        PutRegistry::new(puts, PutDescriptor::new(default, PutOptions::default()))
    }

    fn descriptors(names: &[&str]) -> Vec<PutDescriptor> {
        names
            .iter()
            .map(|n| PutDescriptor::new(*n, PutOptions::default()))
            .collect()
    }

    fn seed_names(corpus: &[(Trace<TestProtocolTypes>, &'static str)]) -> Vec<&'static str> {
        corpus.iter().map(|(_, name)| *name).collect()
    }

    #[test]
    fn build_corpus_unions_and_dedups_first_wins() {
        let reg = registry(vec![CapFactory {
            name: "put_with_alpha".into(),
            capabilities: vec!["cap_alpha"],
        }]);
        let corpus = build_corpus_with(
            BUILDERS,
            &reg,
            &descriptors(&["put_with_alpha"]),
            &["alpha".to_string(), "beta".to_string()],
        );
        // `common_seed` comes from alpha (listed first) and is not duplicated by beta.
        assert_eq!(
            seed_names(&corpus),
            vec!["common_seed", "alpha_seed", "beta_seed"]
        );
    }

    #[test]
    fn build_corpus_intersects_across_puts() {
        let reg = registry(vec![
            CapFactory {
                name: "put_with_alpha".into(),
                capabilities: vec!["cap_alpha"],
            },
            CapFactory {
                name: "put_without_alpha".into(),
                capabilities: vec![],
            },
        ]);
        let corpus = build_corpus_with(
            BUILDERS,
            &reg,
            &descriptors(&["put_with_alpha", "put_without_alpha"]),
            &["alpha".to_string()],
        );
        // `alpha_seed` is only supported by `put_with_alpha`, so the intersection drops it.
        assert_eq!(seed_names(&corpus), vec!["common_seed"]);
    }

    #[test]
    fn build_corpus_skips_unknown_corpus() {
        let reg = registry(vec![CapFactory {
            name: "put".into(),
            capabilities: vec![],
        }]);
        let corpus = build_corpus_with(
            BUILDERS,
            &reg,
            &descriptors(&["put"]),
            &["does_not_exist".to_string()],
        );
        assert!(corpus.is_empty());
    }

    #[test]
    fn build_corpus_all_expands_to_every_registered_corpus() {
        let reg = registry(vec![CapFactory {
            name: "put_with_alpha".into(),
            capabilities: vec!["cap_alpha"],
        }]);
        let corpus = build_corpus_with(
            BUILDERS,
            &reg,
            &descriptors(&["put_with_alpha"]),
            &[ALL_CORPORA.to_string()],
        );
        // Same result as explicitly listing every registered corpus.
        assert_eq!(
            seed_names(&corpus),
            vec!["common_seed", "alpha_seed", "beta_seed"]
        );
    }
}
