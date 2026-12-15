use std::any::Any;
use std::borrow::Cow;
use std::cmp::min;
use std::ops::Not;

use libafl::mutators::mutations::{
    BitFlipMutator, ByteAddMutator, ByteDecMutator, ByteFlipMutator, ByteIncMutator,
    ByteInterestingMutator, ByteNegMutator, ByteRandMutator, BytesCopyMutator, BytesDeleteMutator,
    BytesExpandMutator, BytesInsertCopyMutator, BytesInsertMutator, BytesRandInsertMutator,
    BytesRandSetMutator, BytesSetMutator, BytesSwapMutator, DwordAddMutator,
    DwordInterestingMutator, QwordAddMutator, WordAddMutator, WordInterestingMutator,
};
use libafl::prelude::*;
use libafl_bolts::bolts_prelude::Merge;
use libafl_bolts::prelude::{tuple_list, tuple_list_type};
use libafl_bolts::rands::Rand;
use libafl_bolts::Named;

use super::utils::{
    choose_filtered, choose_term_path_filtered, find_term, find_term_mut, TermConstraints,
    TracePath,
};
use crate::algebra::{Term, TermType};
use crate::fuzzer::sanitizer::lsan::LeakWindow;
use crate::fuzzer::utils::choose_term_filtered_mut;
use crate::protocol::{ProtocolBehavior, ProtocolTypes};
use crate::trace::{Action, ConfigTrace, Spawner, StepNumber, Trace, TraceContext};

/* List from: https://docs.rs/libafl/latest/src/libafl/mutators/havoc_mutations.rs.html#60
    BitFlipMutator,
    ByteFlipMutator,
    ByteIncMutator,
    ByteDecMutator,
    ByteNegMutator,
    ByteRandMutator,
    ByteAddMutator,
    WordAddMutator,
    DwordAddMutator,
    QwordAddMutator,
    ByteInterestingMutator,
    WordInterestingMutator,
    DwordInterestingMutator,
    BytesDeleteMutator,
    BytesDeleteMutator,
    BytesDeleteMutator,
    BytesDeleteMutator,
    BytesExpandMutator,
    BytesInsertMutator,
    BytesRandInsertMutator,
    BytesSetMutator,
    BytesRandSetMutator,
    BytesCopyMutator,
    BytesInsertCopyMutator,
    BytesSwapMutator,
    CrossoverInsertMutator,
    CrossoverReplaceMutator,
*/

pub type HavocMutationsTypeDY<S, PT> = tuple_list_type!(
    BitFlipMutatorDY<S, PT>,
    ByteFlipMutatorDY<S, PT>,
    ByteIncMutatorDY<S, PT>,
    ByteDecMutatorDY<S, PT>,
    ByteNegMutatorDY<S, PT>,
    ByteRandMutatorDY<S, PT>,
    ByteAddMutatorDY<S, PT>,
    WordAddMutatorDY<S, PT>,
    DwordAddMutatorDY<S, PT>,
    QwordAddMutatorDY<S, PT>,
    ByteInterestingMutatorDY<S, PT>,
    WordInterestingMutatorDY<S, PT>,
    DwordInterestingMutatorDY<S, PT>,
    BytesDeleteMutatorDY<S, PT>,
    BytesDeleteMutatorDY<S, PT>,
    BytesDeleteMutatorDY<S, PT>,
    BytesDeleteMutatorDY<S, PT>,
    BytesExpandMutatorDY<S, PT>,
    BytesLargeExpandMutatorDY<S, PT>, // NEW! Different from classical havoc!!
    BytesInsertMutatorDY<S, PT>,
    BytesRandInsertMutatorDY<S, PT>,
    BytesSetMutatorDY<S, PT>,
    BytesRandSetMutatorDY<S, PT>,
    BytesCopyMutatorDY<S, PT>,
    BytesInsertCopyMutatorDY<S>,
    BytesSwapMutatorDY<S>,
    CrossoverInsertMutatorDY<S, PT>,
    CrossoverReplaceMutatorDY<S, PT>,
    SpliceMutatorDY<S, PT>,
);

pub type BitMutations<'harness, PB, PT, S> = tuple_list_type!(
    MakeMessage<'harness, PB>,
    ReadMessage<'harness, PB>,
    BitFlipMutatorDY<S, PT>,
    ByteFlipMutatorDY<S, PT>,
    ByteIncMutatorDY<S, PT>,
    ByteDecMutatorDY<S, PT>,
    ByteNegMutatorDY<S, PT>,
    ByteRandMutatorDY<S, PT>,
    ByteAddMutatorDY<S, PT>,
    WordAddMutatorDY<S, PT>,
    DwordAddMutatorDY<S, PT>,
    QwordAddMutatorDY<S, PT>,
    ByteInterestingMutatorDY<S, PT>,
    WordInterestingMutatorDY<S, PT>,
    DwordInterestingMutatorDY<S, PT>,
    BytesDeleteMutatorDY<S, PT>,
    BytesDeleteMutatorDY<S, PT>,
    BytesDeleteMutatorDY<S, PT>,
    BytesDeleteMutatorDY<S, PT>,
    BytesExpandMutatorDY<S, PT>,
    BytesLargeExpandMutatorDY<S, PT>,
    BytesInsertMutatorDY<S, PT>,
    BytesRandInsertMutatorDY<S, PT>,
    BytesSetMutatorDY<S, PT>,
    BytesRandSetMutatorDY<S, PT>,
    BytesCopyMutatorDY<S, PT>,
    BytesInsertCopyMutatorDY<S>,
    BytesSwapMutatorDY<S>,
    CrossoverInsertMutatorDY<S, PT>,
    CrossoverReplaceMutatorDY<S, PT>,
    SpliceMutatorDY<S, PT>,
);

pub type AllMutations<'harness, PT, PB, S> = tuple_list_type!(
    RepeatMutator<S>,
    SkipMutator<S>,
    ReplaceReuseMutator<S>,
    ReplaceMatchMutator<S, PT>,
    RemoveAndLiftMutator<S>,
    GenerateMutator<'harness, S, PB>,
    SwapMutator<S>,
    crate::fuzzer::config_mutations::ConfigMutator<S, PT>,
    MakeMessage<'harness, PB>,
    ReadMessage<'harness, PB>,
    BitFlipMutatorDY<S, PT>,
    ByteFlipMutatorDY<S, PT>,
    ByteIncMutatorDY<S, PT>,
    ByteDecMutatorDY<S, PT>,
    ByteNegMutatorDY<S, PT>,
    ByteRandMutatorDY<S, PT>,
    ByteAddMutatorDY<S, PT>,
    WordAddMutatorDY<S, PT>,
    DwordAddMutatorDY<S, PT>,
    QwordAddMutatorDY<S, PT>,
    ByteInterestingMutatorDY<S, PT>,
    WordInterestingMutatorDY<S, PT>,
    DwordInterestingMutatorDY<S, PT>,
    BytesDeleteMutatorDY<S, PT>,
    BytesDeleteMutatorDY<S, PT>,
    BytesDeleteMutatorDY<S, PT>,
    BytesDeleteMutatorDY<S, PT>,
    BytesExpandMutatorDY<S, PT>,
    BytesLargeExpandMutatorDY<S, PT>,
    BytesInsertMutatorDY<S, PT>,
    BytesRandInsertMutatorDY<S, PT>,
    BytesSetMutatorDY<S, PT>,
    BytesRandSetMutatorDY<S, PT>,
    BytesCopyMutatorDY<S, PT>,
    BytesInsertCopyMutatorDY<S>,
    BytesSwapMutatorDY<S>,
    CrossoverInsertMutatorDY<S, PT>,
    CrossoverReplaceMutatorDY<S, PT>,
    SpliceMutatorDY<S, PT>,
);

#[must_use]
pub fn havoc_mutations_dy<S: HasRand + HasMaxSize + HasCorpus<Trace<PT>>, PT: ProtocolTypes>(
    mutation_config: MutationConfig,
) -> HavocMutationsTypeDY<S, PT> {
    tuple_list!(
        BitFlipMutatorDY::new(mutation_config),
        ByteFlipMutatorDY::new(mutation_config),
        ByteIncMutatorDY::new(mutation_config),
        ByteDecMutatorDY::new(mutation_config),
        ByteNegMutatorDY::new(mutation_config),
        ByteRandMutatorDY::new(mutation_config),
        ByteAddMutatorDY::new(mutation_config),
        WordAddMutatorDY::new(mutation_config),
        DwordAddMutatorDY::new(mutation_config),
        QwordAddMutatorDY::new(mutation_config),
        ByteInterestingMutatorDY::new(mutation_config),
        WordInterestingMutatorDY::new(mutation_config),
        DwordInterestingMutatorDY::new(mutation_config),
        BytesDeleteMutatorDY::new(mutation_config),
        BytesDeleteMutatorDY::new(mutation_config),
        BytesDeleteMutatorDY::new(mutation_config),
        BytesDeleteMutatorDY::new(mutation_config),
        BytesExpandMutatorDY::new(mutation_config),
        BytesLargeExpandMutatorDY::new(mutation_config),
        BytesInsertMutatorDY::new(mutation_config),
        BytesRandInsertMutatorDY::new(mutation_config),
        BytesSetMutatorDY::new(mutation_config),
        BytesRandSetMutatorDY::new(mutation_config),
        BytesCopyMutatorDY::new(mutation_config),
        BytesInsertCopyMutatorDY::new(mutation_config),
        BytesSwapMutatorDY::new(mutation_config),
        CrossoverInsertMutatorDY::new(mutation_config),
        CrossoverReplaceMutatorDY::new(mutation_config),
        SpliceMutatorDY::new(mutation_config),
    )
}

#[must_use]
pub fn bit_mutations_dy<S: HasRand + HasMaxSize + HasCorpus<Trace<PT>>, PT: ProtocolTypes, PB>(
    mutation_config: MutationConfig,
    put_registry: &PutRegistry<PB>,
) -> BitMutations<'_, PB, PT, S>
where
    PB: ProtocolBehavior,
{
    tuple_list!(
        MakeMessage::new(mutation_config, put_registry),
        ReadMessage::new(mutation_config, put_registry)
    )
    .merge(havoc_mutations_dy(mutation_config))
}

pub fn all_mutations<'harness, S, PT: ProtocolTypes, PB>(
    mutation_config: MutationConfig,
    signature: &'static Signature<PT>,
    put_registry: &'harness PutRegistry<PB>,
) -> AllMutations<'harness, PT, PB, S>
where
    S: HasCorpus<Trace<PT>> + HasMetadata + HasMaxSize + HasRand,
    PB: ProtocolBehavior<ProtocolTypes = PT>,
{
    dy_mutations(mutation_config, signature, put_registry)
        .merge(bit_mutations_dy(mutation_config, put_registry))
}

// --------------------------------------------------------------------------------------------------
// MakeMessage mutation
// --------------------------------------------------------------------------------------------------

/// MAKE MESSAGE: transforms a sub term into a message which can then be mutated using havoc
pub struct MakeMessage<'a, PB> {
    put_registry: &'a PutRegistry<PB>,
    config: MutationConfig,
}

impl<'a, PB> MakeMessage<'a, PB> {
    #[must_use]
    pub const fn new(config: MutationConfig, put_registry: &'a PutRegistry<PB>) -> Self {
        Self {
            config,
            put_registry,
        }
    }
}

/// Executes `tr` until its step `step` (excluded), which may be a step of a prior trace (see
/// [`Trace::execute_until`]), then the precomputations of that step, so that its terms can be
/// evaluated in `ctx` as [`InputAction::execute`] would evaluate them.
///
/// Each sub-trace runs as [`ProtocolTypes::preprocess_trace`] gives it, as in
/// [`Trace::execute_until_wrap`]. The sub-trace of `step`, preprocessed, is returned when it
/// differs from the one in `tr` (`None`: the one in `tr`), and the terms of the step must be
/// evaluated in it: in `tr`, a term the preprocessing rewrites (e.g. an SSH auto counter) still
/// evaluates to its placeholder. The preprocessing keeps the step count and the term paths, so a
/// path addresses the same term in both, see [`find_step_term`].
///
/// The PUTs are reseeded first, as for a real execution: a payload can hold what a step derives
/// from their messages (e.g. a packet sealed under the session keys), which must be what the
/// execution the payload is meant for will derive.
///
/// [`InputAction::execute`]: crate::trace::InputAction
fn execute_until_term<PT: ProtocolTypes, PB: ProtocolBehavior<ProtocolTypes = PT>>(
    tr: &Trace<PT>,
    step: StepNumber,
    ctx: &mut TraceContext<PB>,
) -> Result<Option<Trace<PT>>, crate::error::Error> {
    if ctx.config_trace.with_reseed {
        ctx.determinism_reseed();
    }
    tr.execute_until(ctx, step, &mut 0, true)?;
    let sub_trace = tr
        .sub_trace(step.trace)
        .ok_or_else(|| crate::error::Error::Term(format!("no sub-trace for the {step}")))?;
    let preprocessed = PT::preprocess_trace(sub_trace);
    let effective = preprocessed.as_ref().unwrap_or(sub_trace);
    if let Some(Action::Input(input)) = effective.steps.get(step.step).map(|s| &s.action) {
        input.execute_precomputations(ctx)?;
    }
    Ok(preprocessed)
}

/// The term at `path` in `tr`, evaluated as its execution evaluates it: in the preprocessed
/// sub-trace `preprocessed` of its step when there is one (see `execute_until_term`), in `tr`
/// otherwise.
fn find_step_term<'a, PT: ProtocolTypes>(
    tr: &'a Trace<PT>,
    preprocessed: Option<&'a Trace<PT>>,
    path: &TracePath,
) -> Option<&'a Term<PT>> {
    match preprocessed {
        // the sub-trace alone: its own steps are its last sub-trace
        Some(sub_trace) => find_term(
            sub_trace,
            &(sub_trace.main_step_number(path.0.step), path.1.clone()),
        ),
        None => find_term(tr, path),
    }
}

/// `MakeMessage` on the term at path `path` in `tr`: the term gets as payload its encoding in
/// the trace as it runs (see `execute_until_term`).
pub fn make_message_term<PT: ProtocolTypes, PB: ProtocolBehavior<ProtocolTypes = PT>>(
    tr: &mut Trace<PT>,
    path: &TracePath,
    ctx: &mut TraceContext<PB>,
) -> Result<(), crate::error::Error> {
    log::debug!("make_message_term: executing until the {}", path.0);
    // Only execute shorter trace: until the step of the term, then the precomputations of the step
    let preprocessed = execute_until_term(tr, path.0, ctx).map_err(|e| {
        // 20% to 50% MakeMessage mutations fail, so this is a bit costly :(
        // TODO: we could memoize the term evaluation in a Option<ConcreteMessage> and use that here
        log::debug!("mutation::MakeMessage trace is not executable until the {},\
            could only happen if this mutation is scheduled with other mutations that create a non-executable trace.\
            Error: {e}. Skipped MakeMessage...", path.0);
        log::trace!("{}", &tr);
        e
    })?;
    let t = find_step_term(tr, preprocessed.as_ref(), path)
        .expect("make_message_term - Should never happen.");
    let eval_0 = t.evaluate_symbolic(ctx)?; // we compute the original encoding, without payloads!

    let t = find_term_mut(tr, path).expect("make_message_term - Should never happen.");
    t.add_payload(eval_0);
    Ok(())
}

impl<'a, S, PT: ProtocolTypes, PB: ProtocolBehavior<ProtocolTypes = PT>> Mutator<Trace<PT>, S>
    for MakeMessage<'a, PB>
where
    S: HasRand,
    PB: ProtocolBehavior<ProtocolTypes = PT>,
{
    fn mutate(&mut self, state: &mut S, trace: &mut Trace<PT>) -> Result<MutationResult, Error> {
        log::debug!("[Bit] Start mutate with {}", self.name());
        if !self.config.with_bit_level {
            log::debug!("[Mutation-bit] Mutate MakeMessage skipped because bit-level mutations are disabled");
            return Ok(MutationResult::Skipped);
        }
        let nb_payloads = trace.all_payloads().len();
        let nb_payloads_no_readable = trace
            .all_payloads()
            .iter()
            .filter(|p| !p.metadata.readable)
            .count();
        let nb_terms = trace.total_steps();
        let payloads_term_ratio = nb_payloads / std::cmp::max(1, nb_terms);
        let no_more_new_payloads =
            payloads_term_ratio > self.config.term_constraints.threshold_max_payloads_per_term;
        if no_more_new_payloads {
            log::debug!("[MakeMessage] on a trace with too many payloads: {trace}")
        } else {
            log::debug!("[MakeMessage] Do a regular MakeMessage")
        }
        let rand = state.rand_mut();
        let mut constraints_make_message = TermConstraints {
            must_be_symbolic: true, /* we exclude non-symbolic terms, which were already mutated
                                     * with MakeMessage */
            no_payload_in_subterm: false, /* change to true to exclude picking a term with a
                                           * payload in a sub-term */
            // TODO: we may want to set no_payload_subterm to true
            // pros of adding: less mutations on sub-terms that could be subsumed by mutations on a
            // larger term done in the first place cons: might be useful to first
            // shotgun small mutations on a small term to make the trace progress with possibly more
            // actions and then do larger mutations on a larger term from there
            // (might have an impact later). TODO: balance out this trade-off
            must_payload_in_subterm: no_more_new_payloads, /* change to true when there are too
                                                            * many payloads already */
            not_inside_list: true, /* true means we are not picking terms inside list (like
                                    * fn_append in the middle) */
            // we set it to true since it would otherwise be redundant with picking each of the item
            // as mutated term
            weighted_depth: false, /* true means we select a sub-term by giving higher-priority
                                    * to deeper sub-terms */
            // Set two lasts to false now as this allows to find more case for now.
            // TODO: fix reservoir sampling and set this to true (as well as in
            // integration_test/term_zoo.rs)
            not_readable: true,
            ..self.config.term_constraints
        };
        if !self.config.with_dy {
            constraints_make_message.must_be_root = true;
        }

        // If debug mode, test that trace has no focus and panic otherwise
        #[cfg(any(debug_assertions, feature = "debug"))]
        if trace.get_focus().is_some() {
            log::error!(
                "[MakeMessage] with_focus is set but trace has a focus already: {:?}. Trace:\n{trace}",
                trace.get_focus().unwrap()
            );
            return Ok(MutationResult::Skipped);
        }

        // choose a random sub term
        if let Some(trace_path) = if self.config.with_focus {
            if nb_payloads > 0 && payloads_term_ratio > 1 {
                if nb_payloads_no_readable == 0 {
                    log::debug!("[MakeMessage] With focus and enough existing payloads but all are readable. Skipping...");
                    return Ok(MutationResult::Skipped);
                }
                log::debug!(
                    "[MakeMessage] With focus and enough existing payloads: randomly picking one"
                );
                constraints_make_message.must_be_symbolic = false;
                constraints_make_message.must_payload_in_subterm = false;
                if let Some((_, trace_path)) = choose_filtered(
                    trace,
                    &constraints_make_message,
                    |t| !t.is_symbolic(),
                    state.rand_mut(),
                ) {
                    log::debug!("[MakeMessage] Picked existing payload and focus set to it: {trace_path:?}. Mutated.");
                    trace.set_focus(trace_path.clone());
                    Some(trace_path)
                } else {
                    log::error!("[MakeMessage] Skipped as we failed selecting a term with existing payloads while there is at least one payload. Trace: {trace}. Constraints: {:?}.", constraints_make_message);
                    return Ok(MutationResult::Skipped);
                }
            } else {
                log::debug!("[MakeMessage] With focus and no enough existing payloads, picking a random term");
                choose_filtered(trace, &constraints_make_message, |t| !t.is_no_bit(), rand)
                    .map(|(_, p)| p)
            }
        } else {
            log::debug!("[MakeMessage] Without focus, picking a random term");
            choose_filtered(trace, &constraints_make_message, |t| !t.is_no_bit(), rand)
                .map(|(_, p)| p)
        } {
            log::debug!(
                "[Mutation-bit] Mutate MakeMessage on term\n{}",
                find_term(trace, &trace_path).expect("make_message_term - Should never happen.")
            );
            // the leak oracle does not judge this execution, but remembers the libraries' state
            // it leaves (declared first: dropped after the agents of `ctx`)
            let _observed = LeakWindow::observe::<PB>();
            let spawner = Spawner::new(self.put_registry.clone());
            // log::trace!("Using self.put_registry {:?} to compute ctx",
            // self.put_registry.default().name());
            let mut ctx = TraceContext::new_config(
                spawner,
                ConfigTrace {
                    with_bit_level: self.config.with_bit_level,
                    ..Default::default()
                },
            );
            if self.config.with_focus {
                MM_EXEC.increment();
            }
            BIT_EXEC.increment();
            match make_message_term(trace, &trace_path, &mut ctx) {
                // TODO: possibly we would need to make sure the mutated trace can be executed (if
                // not directly dropped by the feedback loop once executed).
                // TODO: maybe add a consistency check: same encoding by reading/encoding
                Ok(()) => {
                    log::debug!("mutation::MakeMessage successful!");
                    if self.config.with_focus {
                        MM_EXEC_SUCCESS.increment();
                        log::debug!("mutation::MakeMessage set focus on {trace_path:?}");
                        trace.set_focus(trace_path);
                    }
                    BIT_EXEC_SUCCESS.increment();
                    Ok(MutationResult::Mutated)
                }
                Err(e) => {
                    log::warn!(
                        "mutation::MakeMessage failed (with_focus: {}) due to {e}",
                        self.config.with_focus
                    );
                    log::debug!("mutation::MakeMessage failed due to {e}");
                    log::debug!("       Skipped {}", self.name());
                    Ok(MutationResult::Skipped)
                }
            }
        } else {
            log::debug!(
                "mutation::MakeMessage failed to choose term in trace:\n {}",
                &trace
            );
            log::debug!("       Skipped {}", self.name());
            Ok(MutationResult::Skipped)
        }
    }

    #[inline]
    fn post_exec(&mut self, _state: &mut S, _new_corpus_id: Option<CorpusId>) -> Result<(), Error> {
        Ok(())
    }
}

impl<'a, PB> Named for MakeMessage<'a, PB>
where
    PB: ProtocolBehavior,
{
    fn name(&self) -> &Cow<'static, str> {
        &Cow::Borrowed("MakeMessage")
    }
}

// --------------------------------------------------------------------------------------------------
// ReadMessage mutation
// --------------------------------------------------------------------------------------------------

/// READ MESSAGE: picks a sub-term having itself a sub-term with payload, evaluate, read and
/// performs an in-place replacement
pub struct ReadMessage<'a, PB> {
    config: MutationConfig,
    put_registry: &'a PutRegistry<PB>,
}

impl<'a, PB> ReadMessage<'a, PB> {
    #[must_use]
    pub const fn new(config: MutationConfig, put_registry: &'a PutRegistry<PB>) -> Self {
        Self {
            config,
            put_registry,
        }
    }
}

/// `ReadMessage` on the term at path `path` in `tr`: the term is evaluated in the trace as it
/// runs (see `execute_until_term`).
pub fn read_message_term<PT: ProtocolTypes, PB: ProtocolBehavior<ProtocolTypes = PT>>(
    tr: &mut Trace<PT>,
    path: &TracePath,
    ctx: &mut TraceContext<PB>,
) -> Result<(), crate::error::Error> {
    // Only execute shorter trace: until the step of the term, then the precomputations of the step
    log::debug!("Try eval until the {}", path.0);
    let preprocessed = execute_until_term(tr, path.0, ctx).map_err(|e| {
        log::debug!("mutation::ReadMessage trace is not executable until the {}, \
            could only happen if this mutation is scheduled with other mutations that create a non-executable trace. Skipped ReadMessage\
            Error: {e}. Skipping ReadMessage...", path.0);
        log::trace!("{}", &tr);
        e
    })?;
    let t = find_step_term(tr, preprocessed.as_ref(), path)
        .expect("read_message_term - Should never happen.");
    log::debug!(
        "[mutation::ReadMessage] [read_message_term] Mutate ReadMessage on term\n{}\n Trying read for type shape: {} and type id : {:?}",
        t, t.get_type_shape(), t.term.type_id()
    );
    // Evaluate the term and try to read it into the term type
    let eval = t.evaluate(ctx)?; // We do not measure failure or not for this specific eval (less costly than trace execution)
    let read_term = PB::try_read_bytes(&eval, t.get_type_shape().clone().into())?; // skip if try_read fails

    // The evaluation of this readable term eval_read is likely NOT the original evaluation itself
    // eval. What we keep here is eval_read since we aim to store the re-interpretation of the
    // payload. Note that when eval != eval_read, it likely means that `t` is length-prefixed or has
    // some headers and that havoc mutations have messed up with those or the payload length. We
    // will loose part of this. However, it is likely that we could have ReadMessage a
    // strict-subterm instead to avoid this.
    let eval_read = read_term.get_encoding();

    #[cfg(any(debug_assertions, feature = "debug"))]
    if PB::try_read_bytes(&eval_read, t.get_type_shape().clone().into()).is_err() {
        log::error!("[mutation::ReadMessage] [read_message_term] Failed to read eval_read\n - t: {t}\n - eval: {eval:?}\n - read_term: {read_term:?}\n - eval_read: {eval_read:?}\n - type shape: {:?} and type id : {:?}",
            t.get_type_shape(), t.term.type_id());
    }

    let t = find_term_mut(tr, path).expect("read_message_term - Should never happen.");
    t.add_payload_readable(eval_read);
    Ok(())
}

impl<'a, S, PT: ProtocolTypes, PB: ProtocolBehavior<ProtocolTypes = PT>> Mutator<Trace<PT>, S>
    for ReadMessage<'a, PB>
where
    S: HasRand,
    PB: ProtocolBehavior<ProtocolTypes = PT>,
{
    fn mutate(&mut self, state: &mut S, trace: &mut Trace<PT>) -> Result<MutationResult, Error> {
        log::debug!("[Bit] Start mutate with {}", self.name());
        let focus = trace.get_focus().cloned();
        if self.config.with_focus {
            trace.clear_focus(); // to save a bit of memory (no need to serialize focus in the
                                 // corpus!)
        }
        if !self.config.with_bit_level {
            log::debug!("[Mutation-bit] Mutate ReadMessage skipped because bit-level mutations are disabled");
            return Ok(MutationResult::Skipped);
        }
        let rand = state.rand_mut();
        let mut constraints_read_message = TermConstraints {
            no_payload_in_subterm: false, /* change to true to exclude picking a term with a
                                           * payload in a sub-term */
            not_inside_list: true, /* true means we are not picking terms inside list (like
                                    * fn_append in the middle) */
            weighted_depth: false, /* true means we select a sub-term by giving higher-priority
                                    * to deeper sub-terms */
            not_readable: true,
            must_be_det: true, // do not make read on a non det term !
            ..self.config.term_constraints
        };
        if !self.config.with_dy {
            constraints_read_message.must_be_root = true;
        }
        let chosen_path = if self.config.with_focus {
            if let Some(trace_path) = focus {
                // We skip ReadMessage with proba 1/4 in focus mode!
                let proba = 1.0 / 4.0;
                let max_range = (1_000_000_000.0 * proba) as usize;
                if !rand.between(0, 1_000_000_000 - 1) < max_range {
                    log::debug!("read_message_term: skipping as we do in 3/4 of times");
                    return Ok(MutationResult::Skipped);
                }
                // If focus was already set, we use it as is!
                // TODO: investigate whether we still want to explore application on parents
                log::debug!("read_message_term::mutate - Using focus {trace_path:?}");
                trace_path.clone()
            } else {
                log::debug!("read_message_term::mutate - No focus set and yet with_focus config. Should only happen when initial MakeMessage failed! Skipping...");
                return Ok(MutationResult::Skipped); // First MakeMessage failed, we won't apply
                                                    // further mutations then
            }
        } else {
            // Randomly choose a random sub term
            // Specifically for ReadMessage, we should prioritize terms close to a sub-term with
            // payloads. We first randomly pick a term with payload. With proba p:=1/2 we pick
            // that one. With proba. p:=p/2 we pick the parent term, etc.
            if let Some(mut chosen_path) = choose_term_path_filtered(
                trace,
                |x| x.is_symbolic().not(),
                &constraints_read_message,
                rand,
            ) {
                log::debug!("[ReadMessage] Initially picked term at {chosen_path:?}");
                let term = find_term_mut(trace, &chosen_path)
                    .expect("mutation::ReadMessage::mutate - Should never happen!");
                let payloads = term.payloads.as_ref().expect(
                    "mutation::ReadMessage::mutate - Should never happen, we should have filtered out symbolic terms",
                );
                if !payloads.has_changed() {
                    // Extremely likely that payload.payload == payload.payload0 then!
                    log::debug!("       Skipped {} because payload unchanged", self.name());
                    return Ok(MutationResult::Skipped);
                }
                let mut proba = 1.0 / 2.0;
                while !chosen_path.1.is_empty() {
                    let max_range = (1_000_000_000.0 * proba) as usize;
                    if rand.between(0, 1_000_000_000 - 1) < max_range {
                        log::trace!("[ReadMessage] Going up, proba was {proba}");
                        proba /= 2.0;
                        chosen_path.1.pop();
                    } else {
                        break;
                    }
                }
                log::debug!("[ReadMessage] Finally picked term at {chosen_path:?}");
                chosen_path
            } else {
                log::trace!(
                    "[mutation::ReadMessage] Failed to choose term with payload in trace:\n {}",
                    &trace
                );
                log::warn!(
                    "       Skipped {} as we failed to choose a term with payload in the trace.",
                    self.name()
                );
                return Ok(MutationResult::Skipped);
            }
        };
        let term =
            find_term_mut(trace, &chosen_path).expect("read_message_term - Should never happen.");
        if term.is_list() || term.is_readable() || term.has_no_det() {
            log::debug!(
                "[ReadMessage] Skipping ReadMessage on term\n{term:?}, because it is a list or already readable or has no det"
            );
            return Ok(MutationResult::Skipped);
        }

        // the leak oracle does not judge this execution, but remembers the libraries' state it
        // leaves (declared first: dropped after the agents of `ctx`)
        let _observed = LeakWindow::observe::<PB>();
        let spawner = Spawner::new(self.put_registry.clone());
        // log::trace!("Using self.put_registry {:?} to compute ctx",
        // self.put_registry.default().name());
        let mut ctx = TraceContext::new_config(
            spawner,
            ConfigTrace {
                with_bit_level: self.config.with_bit_level,
                ..Default::default()
            },
        );
        if self.config.with_focus {
            MM_EXEC.increment();
        }
        BIT_EXEC.increment();
        match read_message_term(trace, &chosen_path, &mut ctx) {
            Ok(_) => {
                if self.config.with_focus {
                    MM_EXEC_SUCCESS.increment();
                }
                BIT_EXEC_SUCCESS.increment();
                log::debug!("[ReadMessage] Path chosen: {chosen_path:?}");
                log::debug!("[mutation::ReadMessage] successful!");
                Ok(MutationResult::Mutated)
            }
            Err(e) => {
                log::debug!("[mutation::ReadMessage] failed due to {e}");
                log::debug!("       Skipped {}", self.name());
                Ok(MutationResult::Skipped)
            }
        }
    }

    fn post_exec(&mut self, _state: &mut S, _new_corpus_id: Option<CorpusId>) -> Result<(), Error> {
        Ok(())
    }
}

impl<'a, PB> Named for ReadMessage<'a, PB>
where
    PB: ProtocolBehavior,
{
    fn name(&self) -> &Cow<'static, str> {
        &Cow::Borrowed("ReadMessage")
    }
}

// --------------------------------------------------------------------------------------------------
// Term-level bit-level mutations
// --------------------------------------------------------------------------------------------------

use paste::paste;

use crate::algebra::bitstrings::PayloadMetadata;
use crate::algebra::signature::Signature;
use crate::fuzzer::mutations::{
    dy_mutations, GenerateMutator, MutationConfig, RemoveAndLiftMutator, RepeatMutator,
    ReplaceMatchMutator, ReplaceReuseMutator, SkipMutator, SwapMutator,
};
use crate::fuzzer::stats_stage::{BIT_EXEC, BIT_EXEC_SUCCESS, MM_EXEC, MM_EXEC_SUCCESS};
use crate::put_registry::PutRegistry;

macro_rules! expand_mutation {
    ($mutation:ident) => {
paste!{
        /// mutation definition
pub struct [<$mutation  DY>]<S, PT>
    where
        S: HasRand + HasMaxSize,
        PT: ProtocolTypes,
{
    config: MutationConfig,
    phantom_s: std::marker::PhantomData<(S, PT)>,
}

impl<S, PT> [<$mutation  DY>]<S, PT>
    where
        S: HasRand + HasMaxSize,
        PT: ProtocolTypes,
{
    #[must_use]
    pub const fn new(config: MutationConfig) -> Self {
        Self {
            config: MutationConfig {
                term_constraints: TermConstraints {
                    not_readable: true,
                    ..config.term_constraints
                },
                ..config
            },
            phantom_s: std::marker::PhantomData,
        }
    }
}

impl<S, PT> Mutator<Trace<PT>, S> for [<$mutation  DY>]<S, PT>
    where
        S: HasRand + HasMaxSize,
        PT: ProtocolTypes,
{
    fn mutate(
        &mut self,
        state: &mut S,
        trace: &mut Trace<PT>,
    ) -> Result<MutationResult, Error> {
        log::debug!("[Bit] Start mutate with {}", self.name());

        if !self.config.with_bit_level {
            log::debug!("[Mutation-bit] Mutate {} skipped because bit-level mutations are disabled", self.name());
            return Ok(MutationResult::Skipped)
        }
        match choose_term_with_payload_mut(
            trace,
            state,
            &self.config.term_constraints,
            self.config.with_focus,
        ) {
            Some(to_mutate) => {
                log::debug!("[Mutation-bit] Mutate {} on term\n{to_mutate}", self.name(),);
                if let Some(payloads) = &mut to_mutate.payloads {
                    $mutation.mutate(state, &mut payloads.payload)
                              .and_then(|r| {
                               payloads.set_changed();
                               Ok(r)
                          })
                } else {
                    panic!("mutation::{}::this shouldn't happen since we filtered out terms that are symbolic!", self.name());
                }
            }
            None => {
                log::debug!("       Skipped {}", self.name());
                Ok(MutationResult::Skipped)
            }
        }
    }

    #[inline]
    fn post_exec(
        &mut self,
        _state: &mut S,
        _new_corpus_id: Option<CorpusId>,
    ) -> Result<(), Error> {
        Ok(())
    }
}

impl<S, PT> Named for [<$mutation  DY>]<S, PT>
    where
        S: HasRand + HasMaxSize,
        PT: ProtocolTypes,
{
    fn name(&self) -> &Cow<'static, str> {
        &Cow::Borrowed(stringify!($mutation))
    }
}
}};
}

#[macro_export]
macro_rules! expand_mutations {
    () => {};
    ($mutation:ident) => {
          expand_mutation!($mutation);
    };
    ($mutation:ident,) => {
          expand_mutation!($mutation);
    };
    ($mutation:ident, $($MS:ident),*) => {
          expand_mutation!($mutation);
          $crate::expand_mutations!($($MS),*);
    };
}
// Use of `expand_mutations` is below
expand_mutations!(
    BitFlipMutator,
    ByteFlipMutator,
    ByteIncMutator,
    ByteDecMutator,
    ByteNegMutator,
    ByteRandMutator,
    ByteAddMutator,
    WordAddMutator,
    DwordAddMutator,
    QwordAddMutator,
    ByteInterestingMutator,
    WordInterestingMutator,
    DwordInterestingMutator,
    BytesDeleteMutator,
    BytesExpandMutator,
    BytesLargeExpandMutator,
    BytesInsertMutator,
    BytesRandInsertMutator,
    BytesSetMutator,
    BytesRandSetMutator,
    BytesCopyMutator /* The next 2 require custom implementations:
                      *   BytesInsertCopyMutator,
                      *   BytesSwapMutator,
                      * The three next require to pick up another test-case (cross-over), see
                      * dedicated implementations:
                      *   CrossoverInsertMutator
                      *   CrossoverReplaceMutator
                      *   SpliceMutator */
);

// We could write another macro for the two following mutations
// BytesSwapMutatorDY
pub struct BytesSwapMutatorDY<S>
where
    S: HasRand + HasMaxSize,
{
    config: MutationConfig,
    tmp_buf: BytesSwapMutator,
    phantom_s: std::marker::PhantomData<S>,
}

impl<S> BytesSwapMutatorDY<S>
where
    S: HasRand + HasMaxSize,
{
    #[must_use]
    pub fn new(config: MutationConfig) -> Self {
        Self {
            config: MutationConfig {
                term_constraints: TermConstraints {
                    not_readable: true,
                    ..config.term_constraints
                },
                ..config
            },
            tmp_buf: BytesSwapMutator::new(),
            phantom_s: std::marker::PhantomData,
        }
    }
}

impl<S, PT> Mutator<Trace<PT>, S> for BytesSwapMutatorDY<S>
where
    S: HasRand + HasMaxSize,
    PT: ProtocolTypes,
{
    fn mutate(&mut self, state: &mut S, trace: &mut Trace<PT>) -> Result<MutationResult, Error> {
        log::debug!("[Bit] Start mutate with {}", self.name());

        if !self.config.with_bit_level {
            log::debug!("[Mutation-bit] Mutate BytesSwapMutatorDY skipped because bit-level mutations are disabled");
            return Ok(MutationResult::Skipped);
        }
        match choose_term_with_payload_mut(
            trace,
            state,
            &self.config.term_constraints,
            self.config.with_focus,
        ) {
            Some(to_mutate) => {
                log::debug!("[Mutation-bit] Mutate {} on term\n{to_mutate}", self.name(),);
                if let Some(payloads) = &mut to_mutate.payloads {
                    BytesSwapMutator::mutate(&mut self.tmp_buf, state, &mut payloads.payload).map(
                        |r| {
                            payloads.set_changed();
                            r
                        },
                    )
                } else {
                    panic!("mutation::{}::this shouldn't happen since we filtered out terms that are symbolic!", self.name());
                }
            }
            None => {
                log::debug!("       Skipped {}", self.name());
                Ok(MutationResult::Skipped)
            }
        }
    }

    fn post_exec(&mut self, _state: &mut S, _new_corpus_id: Option<CorpusId>) -> Result<(), Error> {
        Ok(())
    }
}

impl<S> Named for BytesSwapMutatorDY<S>
where
    S: HasRand + HasMaxSize,
{
    fn name(&self) -> &Cow<'static, str> {
        &Cow::Borrowed("BytesSwapMutatorDY")
    }
}

// BytesInsertCopyMutatorDY
pub struct BytesInsertCopyMutatorDY<S>
where
    S: HasRand + HasMaxSize,
{
    config: MutationConfig,
    tmp_buf: BytesInsertCopyMutator,
    phantom_s: std::marker::PhantomData<S>,
}

impl<S> BytesInsertCopyMutatorDY<S>
where
    S: HasRand + HasMaxSize,
{
    #[must_use]
    pub fn new(config: MutationConfig) -> Self {
        Self {
            config: MutationConfig {
                term_constraints: TermConstraints {
                    not_readable: true,
                    ..config.term_constraints
                },
                ..config
            },
            tmp_buf: BytesInsertCopyMutator::new(),
            phantom_s: std::marker::PhantomData,
        }
    }
}

impl<S, PT> Mutator<Trace<PT>, S> for BytesInsertCopyMutatorDY<S>
where
    S: HasRand + HasMaxSize,
    PT: ProtocolTypes,
{
    fn mutate(&mut self, state: &mut S, trace: &mut Trace<PT>) -> Result<MutationResult, Error> {
        log::debug!("[Bit] Start mutate with {}", self.name());

        if !self.config.with_bit_level {
            log::debug!("[Mutation-bit] Mutate BytesInsertCopyMutatorDY skipped because bit-level mutations are disabled");
            return Ok(MutationResult::Skipped);
        }
        match choose_term_with_payload_mut(
            trace,
            state,
            &self.config.term_constraints,
            self.config.with_focus,
        ) {
            Some(to_mutate) => {
                log::debug!("[Mutation-bit] Mutate {} on term\n{to_mutate}", self.name(),);
                if let Some(payloads) = &mut to_mutate.payloads {
                    BytesInsertCopyMutator::mutate(&mut self.tmp_buf, state, &mut payloads.payload)
                        .map(|r| {
                            payloads.set_changed();
                            r
                        })
                } else {
                    panic!("mutation::{}::this shouldn't happen since we filtered out terms that are symbolic!", self.name());
                }
            }
            None => {
                log::debug!("       Skipped {}", self.name());
                Ok(MutationResult::Skipped)
            }
        }
    }

    fn post_exec(&mut self, _state: &mut S, _new_corpus_id: Option<CorpusId>) -> Result<(), Error> {
        Ok(())
    }
}

impl<S> Named for BytesInsertCopyMutatorDY<S>
where
    S: HasRand + HasMaxSize,
{
    fn name(&self) -> &Cow<'static, str> {
        &Cow::Borrowed("BytesInsertCopyMutatorDY")
    }
}

// --------------------------------------------------------------------------------------------------
// Trace-level bit-level mutations --> Cross-over need to consider traces with the HasBytesVec
// trait!
// --------------------------------------------------------------------------------------------------

/// Returns the focused payload or randomly choose a non-symbolic payload in a trace (mutable
/// reference).
pub fn choose_term_with_payload_mut<'a, PT, S>(
    trace: &'a mut Trace<PT>,
    state: &mut S,
    term_constraints: &TermConstraints,
    with_focus: bool,
) -> Option<&'a mut Term<PT>>
where
    S: HasRand + HasMaxSize,
    PT: ProtocolTypes,
{
    if with_focus {
        if let Some(path_trace) = trace.get_focus() {
            log::debug!("choose_term_with_payload_mut -- Focused path: {path_trace:?}");
            let term = find_term_mut(trace, &path_trace.clone())
                .expect("choose_term_with_payload_mut -- should never happen");
            Some(term)
        } else {
            log::debug!("choose_term_with_payload_mut -- No focus set and yet with_focus config. Skipping...");
            None // First MakeMessage failed, we won't apply further mutations then
        }
    } else {
        let res = choose_term_filtered_mut(
            trace,
            |x| x.is_symbolic().not(),
            term_constraints,
            state.rand_mut(),
        );
        log::debug!("choose_term_with_payload_mut -- Chosen term, not focus");
        res
    }
}

/* When !with_focus, possibly randomly choose a payload among the all_payloads vec instead. The distribution won't be the same. Investigate what's best.

/// Randomly choose a payload and its index (nth) in a trace (mutable reference), if there is any
/// and if it has at least 2 bytes. Also returns a mutable ref to the payload metadata.
pub fn choose_payload_mut<'a, PT, S>(
    trace: &'a mut Trace<PT>,
    state: &mut S,
) -> Option<(&'a mut Vec<u8>, usize, &'a mut PayloadMetadata)>
where
    S: HasCorpus + HasRand + HasMaxSize,
    PT: ProtocolTypes,
{
    let mut all_payloads: Vec<&'a mut Payloads> = trace.all_payloads_mut();
    if all_payloads.is_empty() {
        return None;
    }
    let idx = state.rand_mut().between(0, (all_payloads.len() - 1) as u64) as usize;
    let input = all_payloads.remove(idx);
    let metada = &mut input.metadata;
    let input = input.payload.bytes_mut();
    if input.len() < 2 {
        return None;
    }
    Some((input, idx, metada))
}
*/

pub fn choose_payload_mut<'a, PT, S>(
    trace: &'a mut Trace<PT>,
    state: &mut S,
    config: &MutationConfig,
) -> Option<(&'a mut Vec<u8>, &'a mut PayloadMetadata)>
where
    S: HasRand + HasMaxSize,
    PT: ProtocolTypes,
{
    match choose_term_with_payload_mut(trace, state, &config.term_constraints, config.with_focus) {
        Some(term) => {
            let payloads = term
                .payloads
                .as_mut()
                .expect("[choose_payload_mut] should never happen");
            let input = payloads.payload.as_mut();
            if input.len() < 2 {
                log::debug!(
                    "[choose_payload_mut] Skipped because payload is too small: {} bytes",
                    input.len()
                );
                None
            } else {
                Some((input, &mut payloads.metadata))
            }
        }
        None => None,
    }
}

// /// Returns the focused payload or randomly choose over a vector of all payloads a payload in a
// /// trace (mutable reference), if there is any and if it has at least 2 bytes. Also returns a
// /// mutable ref to the payload metadata.
// pub fn choose_payload_mut_<'a, PT, S>(
//     trace: &'a mut Trace<PT>,
//     state: &mut S,
//     config: &MutationConfig,
// ) -> Option<(&'a mut Vec<u8>, &'a mut PayloadMetadata)>
// where
//     S: HasRand + HasMaxSize,
//     PT: ProtocolTypes,
// {
//     if let (true, Some(path_trace)) = (config.with_focus, trace.get_focus()) {
//         let term = find_term_mut(trace, &path_trace.clone())
//             .expect("[choose_payload_mut] should never happen");
//         let payloads = term
//             .payloads
//             .as_mut()
//             .expect("[choose_payload_mut] should never happen");
//         let input = payloads.payload.bytes_mut();
//         if input.len() < 2 {
//             return None;
//         }
//         Some((input, &mut payloads.metadata))
//     } else {
//         let mut all_payloads: Vec<&'a mut Payloads> = trace.all_payloads_mut();
//         if all_payloads.is_empty() {
//             return None;
//         }
//         let idx = state.rand_mut().between(0, (all_payloads.len() - 1) as u64) as usize;
//         let input = all_payloads.remove(idx);
//         let metada = &mut input.metadata;
//         let input = input.payload.bytes_mut();
//         if input.len() < 2 {
//             return None;
//         }
//         Some((input, metada))
//     }
// }

// Randomly choose a payload and its index (n-th) in a trace, if there is any and if it has at
// least 2 bytes
// fn choose_payload<'a, PT, S>(trace: &'a Trace<PT>, state: &mut S) -> Option<(&'a [u8], usize)>
// where
//     S: HasCorpus + HasRand + HasMaxSize,
//     PT: ProtocolTypes,
// {
//     let all_payloads = trace.all_payloads();
//     if all_payloads.is_empty() {
//         return None;
//     }
//     let idx = state.rand_mut().between(0, (all_payloads.len() - 1) as u64) as usize;
//     let input = all_payloads[idx].payload.bytes();
//     if input.len() < 2 {
//         return None;
//     }
//     Some((input, idx))
// }

// Access the n-th payload of a trace, if it exists
// fn get_payload<PT>(trace: &Trace<PT>, idx: usize) -> Option<&[u8]>
// where
//     PT: ProtocolTypes,
// {
//     let all_payloads = trace.all_payloads();
//     if all_payloads.len() <= idx {
//         return None;
//     }
//     let input = all_payloads[idx].payload.bytes();
//     if input.len() < 2 {
//         return None;
//     }
//     Some(input)
// }

/// Copied from `libafl::mutators::mutations`
/// Returns the first and last diff position between the given vectors, stopping at the min len
fn locate_diffs(this: &[u8], other: &[u8]) -> (i64, i64) {
    let mut first_diff: i64 = -1;
    let mut last_diff: i64 = -1;
    for (i, (this_el, other_el)) in this.iter().zip(other.iter()).enumerate() {
        if this_el != other_el {
            if first_diff < 0 {
                first_diff = i as i64;
            }
            last_diff = i as i64;
        }
    }

    (first_diff, last_diff)
}

/// Copied from `libafl::mutators::mutations`
/// Mem move in the own vec
#[inline]
pub(crate) unsafe fn buffer_self_copy<T>(data: &mut [T], from: usize, to: usize, len: usize) {
    debug_assert!(!data.is_empty());
    debug_assert!(from + len <= data.len());
    debug_assert!(to + len <= data.len());
    if len != 0 && from != to {
        let ptr = data.as_mut_ptr();
        unsafe {
            core::ptr::copy(ptr.add(from), ptr.add(to), len);
        }
    }
}

/// Mem move between vecs
#[inline]
pub(crate) unsafe fn buffer_copy<T>(dst: &mut [T], src: &[T], from: usize, to: usize, len: usize) {
    debug_assert!(!dst.is_empty());
    debug_assert!(!src.is_empty());
    debug_assert!(from + len <= src.len());
    debug_assert!(to + len <= dst.len());
    let dst_ptr = dst.as_mut_ptr();
    let src_ptr = src.as_ptr();
    if len != 0 {
        unsafe {
            core::ptr::copy(src_ptr.add(from), dst_ptr.add(to), len);
        }
    }
}

// CrossoverInsertMutatorDY
pub struct CrossoverInsertMutatorDY<S, PT>
where
    S: HasCorpus<Trace<PT>> + HasRand + HasMaxSize,
    PT: ProtocolTypes,
{
    config: MutationConfig,
    phantom_s: std::marker::PhantomData<(S, PT)>,
}

impl<S, PT> CrossoverInsertMutatorDY<S, PT>
where
    S: HasCorpus<Trace<PT>> + HasRand + HasMaxSize,
    PT: ProtocolTypes,
{
    #[must_use]
    pub fn new(config: MutationConfig) -> Self {
        Self {
            config: MutationConfig {
                term_constraints: TermConstraints {
                    not_readable: true,
                    ..config.term_constraints
                },
                ..config
            },
            phantom_s: std::marker::PhantomData,
        }
    }
}

impl<S, PT> Mutator<Trace<PT>, S> for CrossoverInsertMutatorDY<S, PT>
where
    S: HasCorpus<Trace<PT>> + HasRand + HasMaxSize,
    PT: ProtocolTypes,
{
    fn mutate(&mut self, state: &mut S, trace: &mut Trace<PT>) -> Result<MutationResult, Error> {
        log::debug!("[Bit] Start mutate with {}", self.name());

        if !self.config.with_bit_level {
            log::debug!("[Mutation-bit] Mutate CrossoverInsertMutatorDY skipped because bit-level mutations are disabled");
            return Ok(MutationResult::Skipped);
        }

        let Some((input, metadata)) = choose_payload_mut(trace, state, &self.config) else {
            log::debug!("       Skipped {}", self.name());
            return Ok(MutationResult::Skipped);
        };

        // Inlined from libafl::mutators::mutations pub struct CrossoverInsertMutator
        let size = input.len();
        let max_size = state.max_size();
        if size >= max_size {
            log::debug!("       Skipped {}", self.name());
            return Ok(MutationResult::Skipped);
        }

        // We don't want to use the testcase we're already using for splicing
        let idx = random_corpus_id!(state.corpus(), state.rand_mut());

        if let Some(cur) = state.corpus().current() {
            if idx == *cur {
                log::debug!("       Skipped {}", self.name());
                return Ok(MutationResult::Skipped);
            }
        }

        // let other_size = {
        //     let mut other_testcase = state.corpus().get(idx)?.borrow_mut();
        //     other_testcase.load_input(state.corpus())?.bytes().len()
        // };
        let size_vec_payloads = {
            let mut other_testcase = state.corpus().get(idx)?.borrow_mut();
            let other_input_trace = other_testcase.load_input(state.corpus())?;
            other_input_trace.all_payloads().len()
        };
        if size_vec_payloads < 1 {
            log::debug!("       Skipped {}", self.name());
            return Ok(MutationResult::Skipped);
        }
        let payload_idx = state // we need to split the choice of other_input int two steps to
            // avoid borrow checker issues (state need sto be immutably borrowed to access the
            // corpus and mutably borrowed to pick a random payload in the chosen trace)
            .rand_mut()
            .between(0, size_vec_payloads - 1);
        let other_size = {
            let other_testcase = state.corpus().get(idx)?.borrow_mut();
            // Input will already be loaded.
            let other_input = other_testcase.input().as_ref().unwrap().all_payloads()[payload_idx]
                .payload
                .mutator_bytes();
            other_input.len()
        };
        //

        if other_size < 2 {
            log::debug!("       Skipped {}", self.name());
            return Ok(MutationResult::Skipped);
        }

        let range = rand_range(
            state,
            other_size,
            min(other_size, max_size - size).try_into()?,
        );
        let target = state.rand_mut().below_or_zero(size);

        input.resize(size + range.len(), 0);
        unsafe {
            buffer_self_copy(input, target, target + range.len(), size - target);
        }

        // let other_testcase = state.corpus().get(idx)?.borrow_mut();
        // // No need to load the input again, it'll still be cached.
        // let other = other_testcase.input().as_ref().unwrap();
        let other_testcase = state.corpus().get(idx)?.borrow_mut();
        // Input will already be loaded.
        let other_input = other_testcase.input().as_ref().unwrap().all_payloads()[payload_idx]
            .payload
            .mutator_bytes();
        let _other_size = other_input.len();

        unsafe {
            buffer_copy(input, other_input, range.start, target, range.len());
        }
        metadata.has_changed = true;

        log::debug!("[Mutation-bit] Mutate {} on trace {trace:?} crossing over with corpus id {idx} and payload id {payload_idx}", self.name());
        log::trace!("Trace: {trace}");
        Ok(MutationResult::Mutated)
    }

    fn post_exec(&mut self, _state: &mut S, _new_corpus_id: Option<CorpusId>) -> Result<(), Error> {
        Ok(())
    }
}

impl<S, PT> Named for CrossoverInsertMutatorDY<S, PT>
where
    S: HasCorpus<Trace<PT>> + HasRand + HasMaxSize,
    PT: ProtocolTypes,
{
    fn name(&self) -> &Cow<'static, str> {
        &Cow::Borrowed("CrossoverInsertMutatorDY")
    }
}

pub struct CrossoverReplaceMutatorDY<S, PT>
where
    S: HasCorpus<Trace<PT>> + HasRand + HasMaxSize,
    PT: ProtocolTypes,
{
    config: MutationConfig,
    phantom_s: std::marker::PhantomData<(S, PT)>,
}

impl<S, PT> CrossoverReplaceMutatorDY<S, PT>
where
    S: HasCorpus<Trace<PT>> + HasRand + HasMaxSize,
    PT: ProtocolTypes,
{
    #[must_use]
    pub fn new(config: MutationConfig) -> Self {
        Self {
            config: MutationConfig {
                term_constraints: TermConstraints {
                    not_readable: true,
                    ..config.term_constraints
                },
                ..config
            },
            phantom_s: std::marker::PhantomData,
        }
    }
}

impl<S, PT> Named for CrossoverReplaceMutatorDY<S, PT>
where
    PT: ProtocolTypes,
    S: HasCorpus<Trace<PT>> + HasMaxSize + HasRand,
{
    fn name(&self) -> &Cow<'static, str> {
        &Cow::Borrowed("CrossoverReplaceMutatorDY")
    }
}

impl<S, PT> Mutator<Trace<PT>, S> for CrossoverReplaceMutatorDY<S, PT>
where
    S: HasCorpus<Trace<PT>> + HasRand + HasMaxSize,
    PT: ProtocolTypes,
{
    fn mutate(&mut self, state: &mut S, trace: &mut Trace<PT>) -> Result<MutationResult, Error> {
        log::debug!("[Bit] Start mutate with {}", self.name());

        if !self.config.with_bit_level {
            log::debug!("[Mutation-bit] Mutate CrossoverReplaceMutatorDY skipped because bit-level mutations are disabled");
            return Ok(MutationResult::Skipped);
        }

        let Some((input, metadata)) = choose_payload_mut(trace, state, &self.config) else {
            log::debug!("       Skipped {}", self.name());
            return Ok(MutationResult::Skipped);
        };

        // Inlined from libafl::mutators::mutations pub struct CrossoverReplaceMutator
        let size = input.len();
        if size == 0 {
            log::debug!("       Skipped {}", self.name());
            return Ok(MutationResult::Skipped);
        }

        // We don't want to use the testcase we're already using for splicing
        let idx = random_corpus_id!(state.corpus(), state.rand_mut());
        if let Some(cur) = state.corpus().current() {
            if idx == *cur {
                log::debug!("       Skipped {}", self.name());
                return Ok(MutationResult::Skipped);
            }
        }

        // let other_size = {
        //     let mut other_testcase = state.corpus().get(idx)?.borrow_mut();
        //     other_testcase.load_input(state.corpus())?.bytes().len()
        // };
        let size_vec_payloads = {
            let mut other_testcase = state.corpus().get(idx)?.borrow_mut();
            let other_input_trace = other_testcase.load_input(state.corpus())?;
            other_input_trace.all_payloads().len()
        };
        if size_vec_payloads < 1 {
            log::debug!("       Skipped {}", self.name());
            return Ok(MutationResult::Skipped);
        }
        let payload_idx = state // we need to split the choice of other_input int two steps to
            // avoid borrow checker issues (state need sto be immutably borrowed to access the
            // corpus and mutably borrowed to pick a random payload in the chosen trace)
            .rand_mut()
            .between(0, size_vec_payloads - 1);
        let other_size = {
            let other_testcase = state.corpus().get(idx)?.borrow_mut();
            // Input will already be loaded.
            let other_input = other_testcase.input().as_ref().unwrap().all_payloads()[payload_idx]
                .payload
                .mutator_bytes();
            other_input.len()
        };
        //

        if other_size < 2 {
            log::debug!("       Skipped {}", self.name());
            return Ok(MutationResult::Skipped);
        }

        let target = state.rand_mut().below_or_zero(size);
        let range = rand_range(
            state,
            other_size,
            min(other_size, size - target).try_into()?,
        );

        // let other_testcase = state.corpus().get(idx)?.borrow_mut();
        // // No need to load the input again, it'll still be cached.
        // let other = other_testcase.input().as_ref().unwrap();
        let other_testcase = state.corpus().get(idx)?.borrow_mut();
        // Input will already be loaded.
        let other_input = other_testcase.input().as_ref().unwrap().all_payloads()[payload_idx]
            .payload
            .mutator_bytes();

        unsafe {
            buffer_copy(input, other_input, range.start, target, range.len());
        }
        metadata.has_changed = true;

        log::debug!("[Mutation-bit] Mutate {} on trace {trace:?} crossing over with corpus id {idx} and payload id {payload_idx}", self.name());
        log::trace!("Trace: {trace}");
        Ok(MutationResult::Mutated)
    }

    fn post_exec(&mut self, _state: &mut S, _new_corpus_id: Option<CorpusId>) -> Result<(), Error> {
        Ok(())
    }
}

pub struct SpliceMutatorDY<S, PT>
where
    S: HasCorpus<Trace<PT>> + HasRand + HasMaxSize,
    PT: ProtocolTypes,
{
    config: MutationConfig,
    phantom_s: std::marker::PhantomData<(S, PT)>,
}

impl<S, PT> SpliceMutatorDY<S, PT>
where
    S: HasCorpus<Trace<PT>> + HasRand + HasMaxSize,
    PT: ProtocolTypes,
{
    #[must_use]
    pub fn new(config: MutationConfig) -> Self {
        Self {
            config: MutationConfig {
                term_constraints: TermConstraints {
                    not_readable: true,
                    ..config.term_constraints
                },
                ..config
            },
            phantom_s: std::marker::PhantomData,
        }
    }
}

impl<S, PT> Named for SpliceMutatorDY<S, PT>
where
    PT: ProtocolTypes,
    S: HasCorpus<Trace<PT>> + HasMaxSize + HasRand,
{
    fn name(&self) -> &Cow<'static, str> {
        &Cow::Borrowed("SpliceMutatorDY")
    }
}

impl<S, PT> Mutator<Trace<PT>, S> for SpliceMutatorDY<S, PT>
where
    S: HasCorpus<Trace<PT>> + HasRand + HasMaxSize,
    PT: ProtocolTypes,
{
    fn mutate(&mut self, state: &mut S, trace: &mut Trace<PT>) -> Result<MutationResult, Error> {
        log::debug!("[Bit] Start mutate with {}", self.name());

        if !self.config.with_bit_level {
            log::debug!("[Mutation-bit] Mutate SpliceMutatorDY skipped because bit-level mutations are disabled");
            return Ok(MutationResult::Skipped);
        }

        let Some((input, metadata)) = choose_payload_mut(trace, state, &self.config) else {
            log::trace!("choose_payload_mut failed");
            log::debug!("       Skipped {}", self.name());
            return Ok(MutationResult::Skipped);
        };

        // Inlined from libafl::mutators::mutations pub struct SpliceMutator
        // We don't want to use the testcase we're already using for splicing
        let idx = random_corpus_id!(state.corpus(), state.rand_mut());
        if let Some(cur) = state.corpus().current() {
            if idx == *cur {
                log::trace!("Same other testcase");
                log::debug!("       Skipped {}", self.name());
                return Ok(MutationResult::Skipped);
            }
        }

        // Picking up other payload
        let size_vec_payloads = {
            let mut other_testcase = state.corpus().get(idx)?.borrow_mut();
            let other_input_trace = other_testcase.load_input(state.corpus())?;
            other_input_trace.all_payloads().len()
        };
        if size_vec_payloads < 1 {
            log::trace!("other payload is too short: {size_vec_payloads}");
            log::debug!("       Skipped {}", self.name());
            return Ok(MutationResult::Skipped);
        }
        let payload_idx = state // we need to split the choice of other_input int two steps to
            // avoid borrow checker issues (state need sto be immutably borrowed to access the
            // corpus and mutably borrowed to pick a random payload in the chosen trace)
            .rand_mut()
            .between(0, size_vec_payloads - 1);
        let _other_size = {
            let other_testcase = state.corpus().get(idx)?.borrow_mut();
            // Input will already be loaded.
            let other_input = other_testcase.input().as_ref().unwrap().all_payloads()[payload_idx]
                .payload
                .mutator_bytes();
            other_input.len()
        };
        //

        let (first_diff, last_diff) = {
            let other_testcase = state.corpus().get(idx)?.borrow_mut();
            // Input will already be loaded.
            let other_input = other_testcase.input().as_ref().unwrap().all_payloads()[payload_idx]
                .payload
                .mutator_bytes();

            let mut counter: u32 = 0;
            loop {
                let (f, l) = locate_diffs(input, other_input);

                if f != l && f >= 0 && l >= 2 {
                    break (f as usize, l as usize);
                }
                if counter == 3 {
                    log::trace!("counter is 3");
                    log::debug!("       Skipped {}", self.name());
                    return Ok(MutationResult::Skipped);
                }
                counter += 1;
            }
        };

        let split_at = state.rand_mut().between(first_diff, last_diff);

        let other_testcase = state.corpus().get(idx)?.borrow_mut();
        // Input will already be loaded.
        let other_input = other_testcase.input().as_ref().unwrap().all_payloads()[payload_idx]
            .payload
            .mutator_bytes();

        input.splice(split_at.., other_input[split_at..].iter().copied());
        metadata.has_changed = true;

        log::debug!("[Mutation-bit] Mutate {} on trace {trace:?} crossing over with corpus id {idx} and payload id {payload_idx}", self.name());
        log::trace!("Trace: {trace}");
        Ok(MutationResult::Mutated)
    }

    fn post_exec(&mut self, _state: &mut S, _new_corpus_id: Option<CorpusId>) -> Result<(), Error> {
        Ok(())
    }
}

/***************************************************************************************************
                      New BytesLargeExpandMutator mutation
***************************************************************************************************/

/// Large number of bytes expand mutation for inputs with a bytes vector (expand range: from 2^5 to
/// 2^12)
#[derive(Default, Debug)]
pub struct BytesLargeExpandMutator;

impl<I, S> Mutator<I, S> for BytesLargeExpandMutator
where
    S: HasRand + HasMaxSize,
    I: HasMutatorBytes + ResizableMutator<u8>,
{
    fn mutate(&mut self, state: &mut S, input: &mut I) -> Result<MutationResult, Error> {
        let min_length_log = 5;
        let max_length_log = 12;

        let max_size = state.max_size();
        let size = input.mutator_bytes().len();
        if size == 0 || size >= max_size {
            return Ok(MutationResult::Skipped);
        }
        if size < 1 << min_length_log {
            return Ok(MutationResult::Skipped);
        }
        let len_log = state.rand_mut().between(min_length_log, max_length_log);
        let len = min(1 << len_log, max_size - size);
        let start = state.rand_mut().between(0, size);
        let range = start..(start + len);
        log::trace!("[BytesLargeExpandMutator] len: {len}, range: {range:?}, size: {size}");
        input.resize(size + range.len(), 0);
        unsafe {
            buffer_self_copy(
                input.mutator_bytes_mut(),
                range.start,
                range.start + range.len(),
                size - range.start,
            );
        }
        log::trace!("After mutation, length is: {}", input.mutator_bytes().len());

        Ok(MutationResult::Mutated)
    }

    fn post_exec(&mut self, _state: &mut S, _new_corpus_id: Option<CorpusId>) -> Result<(), Error> {
        Ok(())
    }
}

impl Named for BytesLargeExpandMutator {
    fn name(&self) -> &Cow<'static, str> {
        &Cow::Borrowed("BytesLargexpandMutator")
    }
}

impl BytesLargeExpandMutator {
    /// Creates a new [`BytesLargeExpandMutator`].
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use super::{make_message_term, read_message_term};
    use crate::agent::{AgentDescriptor, AgentName};
    use crate::algebra::test_signature::*;
    use crate::claims::GlobalClaimList;
    use crate::error::Error;
    use crate::fuzzer::mutations::MutationConfig;
    use crate::put::{Put, PutDescriptor, PutOptions};
    use crate::put_registry::{Factory, PutRegistry};
    use crate::term;
    use crate::trace::{
        Action, InputAction, Precomputation, Spawner, Step, StepNumber, Trace, TraceContext,
    };

    fn context() -> TraceContext<TestProtocolBehavior> {
        fn factory() -> Box<dyn Factory<TestProtocolBehavior>> {
            Box::new(TestFactory)
        }
        TraceContext::new(Spawner::new(PutRegistry::new(
            [("teststub", factory())],
            PutDescriptor::new("teststub", PutOptions::empty()),
        )))
    }

    /// One step whose recipe reads, by label, a value that the step itself precomputes. No agent
    /// is needed: the mutations execute the steps before the chosen one, and there are none.
    fn trace_reading_its_precomputation() -> TestTrace {
        let recipe: TestTerm = term! { fn_renegotiation_info_extension(((!"bytes", 0)/Vec<u8>)) };
        Trace {
            prior_traces: vec![],
            descriptors: vec![],
            steps: vec![Step {
                agent: AgentName::first(),
                action: Action::Input(InputAction {
                    precomputations: vec![Precomputation {
                        label: Some("bytes".into()),
                        recipe: term! { fn_empty_bytes_vec },
                    }],
                    recipe,
                }),
            }],
            ..Default::default()
        }
    }

    /// `MakeMessage` evaluates a term of step `i` after executing the steps before `i`: the
    /// precomputations of step `i` have to run in between, or a recipe reading them by label
    /// cannot be evaluated and the mutation is lost.
    #[test_log::test]
    fn make_message_runs_the_precomputations_of_its_step() {
        let mut trace = trace_reading_its_precomputation();
        make_message_term(&mut trace, &(StepNumber::new(0, 0), vec![]), &mut context())
            .expect("the label is available once the step's precomputations ran");
        let Action::Input(input) = &trace.steps[0].action else {
            unreachable!()
        };
        assert!(input.recipe.payloads.is_some(), "the term got its payload");
    }

    /// Both mutations reseed the PUTs before their partial execution, like a real execution.
    #[test_log::test]
    fn make_and_read_message_reseed_the_puts() {
        #[derive(Clone)]
        struct ReseedCounter(Arc<AtomicUsize>);

        impl Factory<TestProtocolBehavior> for ReseedCounter {
            fn create(
                &self,
                _descriptor: &AgentDescriptor<TestPUTConfig>,
                _claims: &GlobalClaimList<TestClaim>,
                _options: &PutOptions,
            ) -> Result<Box<dyn Put<TestProtocolBehavior>>, Error> {
                panic!("this test spawns no agent");
            }

            fn name(&self) -> String {
                "reseed_counter".into()
            }

            fn versions(&self) -> Vec<(String, String)> {
                vec![]
            }

            fn supports(&self, _capability: &str) -> bool {
                false
            }

            fn rng_reseed(&self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }

            fn clone_factory(&self) -> Box<dyn Factory<TestProtocolBehavior>> {
                Box::new(self.clone())
            }
        }

        let reseeds = Arc::new(AtomicUsize::new(0));
        let factory: Box<dyn Factory<TestProtocolBehavior>> =
            Box::new(ReseedCounter(reseeds.clone()));
        let registry = PutRegistry::new(
            [("reseed_counter", factory)],
            PutDescriptor::new("reseed_counter", PutOptions::empty()),
        );

        let mut trace = trace_reading_its_precomputation();
        let mut ctx = TraceContext::new(Spawner::new(registry.clone()));
        make_message_term(&mut trace, &(StepNumber::new(0, 0), vec![]), &mut ctx).unwrap();
        assert_eq!(reseeds.load(Ordering::SeqCst), 1, "MakeMessage");

        let mut trace = trace_reading_its_precomputation();
        let mut ctx = TraceContext::new(Spawner::new(registry));
        let _ = read_message_term(&mut trace, &(StepNumber::new(0, 0), vec![]), &mut ctx); // no reader: codec error
        assert_eq!(reseeds.load(Ordering::SeqCst), 2, "ReadMessage");
    }

    /// Same for `ReadMessage`. The test protocol cannot read bytes back, so the mutation ends on
    /// a codec error, which it only reaches once the term has been evaluated.
    #[test_log::test]
    fn read_message_runs_the_precomputations_of_its_step() {
        let mut trace = trace_reading_its_precomputation();
        let err = read_message_term(&mut trace, &(StepNumber::new(0, 0), vec![]), &mut context())
            .expect_err("the test protocol has no reader");
        assert!(matches!(err, Error::Codec(_)), "unexpected error: {err}");
    }

    /// `MakeMessage` on a term of a prior trace: the sub-traces before it run (none here), then
    /// the precomputations of its step, and the term of the prior trace gets its payload.
    #[test_log::test]
    fn make_message_on_a_step_of_a_prior_trace() {
        let mut trace = Trace {
            prior_traces: vec![trace_reading_its_precomputation()],
            ..trace_reading_its_precomputation()
        };
        make_message_term(&mut trace, &(StepNumber::new(0, 0), vec![]), &mut context())
            .expect("nothing runs before the first step of the first sub-trace");
        let recipe = |trace: &TestTrace| match &trace.steps[0].action {
            Action::Input(input) => input.recipe.clone(),
            Action::Output(_) => unreachable!(),
        };
        assert!(recipe(&trace.prior_traces[0]).payloads.is_some());
        assert!(
            recipe(&trace).payloads.is_none(),
            "the trace itself is unchanged"
        );
    }

    /// `setup_simple_trace` with a prior trace: the root of the first recipe of the prior trace
    /// is the only term with a payload (40 bytes, from `first_byte`).
    fn payload_only_in_a_prior_trace(first_byte: u8) -> TestTrace {
        let mut prior = setup_simple_trace();
        if let Action::Input(input) = &mut prior.steps[0].action {
            input
                .recipe
                .add_payload((0..40u8).map(|b| b.wrapping_add(first_byte)).collect());
        }
        Trace {
            prior_traces: vec![prior],
            ..setup_simple_trace()
        }
    }

    /// Every havoc, crossover and splice mutation reaches a payload of a prior trace.
    #[test_log::test]
    fn bit_mutations_reach_the_payloads_of_the_prior_traces() {
        use libafl::corpus::{Corpus, InMemoryCorpus, Testcase};
        use libafl::mutators::{MutationResult, MutatorsTuple};
        use libafl::state::StdState;
        use libafl_bolts::rands::StdRand;
        use libafl_bolts::tuples::NamedTuple;
        use libafl_bolts::HasLen;

        type State =
            StdState<InMemoryCorpus<TestTrace>, TestTrace, StdRand, InMemoryCorpus<TestTrace>>;
        let state = |seed: u64| -> State {
            let mut corpus = InMemoryCorpus::new();
            for first_byte in [100, 200] {
                corpus
                    .add(Testcase::new(payload_only_in_a_prior_trace(first_byte)))
                    .unwrap();
            }
            StdState::new(
                StdRand::with_seed(seed),
                corpus,
                InMemoryCorpus::new(),
                &mut (),
                &mut (),
            )
            .unwrap()
        };
        let payload = |trace: &TestTrace| trace.all_payloads()[0].payload.clone();
        // structural: a clone draws new ids for its symbols, which the hash ignores
        let main_steps = |trace: &TestTrace| {
            use std::hash::{Hash, Hasher};
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            trace.steps.hash(&mut hasher);
            hasher.finish()
        };

        let original = payload_only_in_a_prior_trace(0);
        assert_eq!(original.all_payloads().len(), 1, "test fixture");
        let mut mutations = super::havoc_mutations_dy::<State, TestProtocolTypes>(
            MutationConfig::default_with_bit(),
        );
        let names = mutations.names();
        for idx in 0..mutations.len() {
            let mut reached = false;
            for seed in 0..200 {
                let mut trace = original.clone();
                let result = mutations
                    .get_and_mutate(idx.into(), &mut state(seed), &mut trace)
                    .unwrap();
                if result == MutationResult::Mutated {
                    assert_eq!(main_steps(&trace), main_steps(&original), "{}", names[idx]);
                    reached |= payload(&trace) != payload(&original);
                }
                if reached {
                    break;
                }
            }
            assert!(reached, "{} never changed the prior trace", names[idx]);
        }
    }

    /// The payloads, the size, the length and the display of a trace include its prior traces.
    #[test_log::test]
    fn payloads_size_length_and_display_include_the_prior_traces() {
        use libafl_bolts::HasLen;

        let trace = payload_only_in_a_prior_trace(0);
        let alone = setup_simple_trace();
        assert!(!trace.is_symbolic());
        assert!(alone.is_symbolic());
        assert_eq!(trace.all_payloads().len(), 1);
        let mut mutable = trace.clone();
        assert_eq!(mutable.all_payloads_mut().len(), 1);
        // a term with a payload counts as one node
        assert_eq!(trace.size(), alone.size() + trace.prior_traces[0].size());
        assert!(trace.prior_traces[0].size() > alone.steps.len());
        assert_eq!(trace.len(), 2 * alone.steps.len());
        assert_eq!(alone.len(), alone.steps.len());

        let display = format!("{trace}");
        assert!(
            display.starts_with("Trace:\nPrior trace #0:\n  "),
            "{display}"
        );
        assert!(display.contains("\nSteps:\n"), "{display}");
        // without prior trace, as before: one line per step
        let display_alone = format!("{alone}");
        let mut expected = String::from("Trace:");
        for step in &alone.steps {
            expected.push_str(&format!("\n{} -> {}", step.agent, step.action));
        }
        assert_eq!(display_alone, expected);
    }
}
