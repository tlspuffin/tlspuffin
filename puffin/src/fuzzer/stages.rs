use std::borrow::Cow;
use std::fmt;
use std::fmt::Debug;
use std::marker::PhantomData;

use libafl::prelude::*;
use libafl_bolts::prelude::*;

use crate::fuzzer::utils::set_step_lock;
use crate::protocol::ProtocolTypes;
use crate::trace::Trace;

/// A [`Mutator`] that schedules one of the embedded mutations on each call.
pub struct FocusScheduledMutator<I, MT, MtPre, MtPost, S>
where
    MT: MutatorsTuple<I, S>,
    MtPre: MutatorsTuple<I, S>,
    MtPost: MutatorsTuple<I, S>,
    S: HasRand,
{
    name: Cow<'static, str>,
    mutations_core: MT,
    mutations_pre: MtPre,
    mutations_post: MtPost,
    max_stack_pow: usize,
    phantom: PhantomData<(I, S)>,
}

impl<I, MT, MtPre, MtPost, S> Debug for FocusScheduledMutator<I, MT, MtPre, MtPost, S>
where
    MT: MutatorsTuple<I, S>,
    MtPre: MutatorsTuple<I, S>,
    MtPost: MutatorsTuple<I, S>,
    S: HasRand,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "FocusScheduledMutator with {} core mutations, {} pre-mutations, {} post-mutations, for Input type {}",
            self.mutations_core.len(),
            self.mutations_pre.len(),
            self.mutations_post.len(),
            core::any::type_name::<I>()
        )
    }
}

impl<I, MT, MtPre, MtPost, S> Named for FocusScheduledMutator<I, MT, MtPre, MtPost, S>
where
    MT: MutatorsTuple<I, S> + NamedTuple,
    MtPre: MutatorsTuple<I, S> + NamedTuple,
    MtPost: MutatorsTuple<I, S> + NamedTuple,
    S: HasRand,
{
    fn name(&self) -> &Cow<'static, str> {
        &self.name
    }
}

impl<I, MT, MtPre, MtPost, S> Mutator<I, S> for FocusScheduledMutator<I, MT, MtPre, MtPost, S>
where
    MT: MutatorsTuple<I, S> + NamedTuple,
    MtPre: MutatorsTuple<I, S> + NamedTuple,
    MtPost: MutatorsTuple<I, S> + NamedTuple,
    S: HasRand,
{
    #[inline]
    fn mutate(&mut self, state: &mut S, input: &mut I) -> Result<MutationResult, Error> {
        self.scheduled_mutate(state, input)
    }

    fn post_exec(&mut self, _state: &mut S, _new_corpus_id: Option<CorpusId>) -> Result<(), Error> {
        Ok(())
    }
}

impl<I, MT, MtPre, MtPost, S> ComposedByMutations for FocusScheduledMutator<I, MT, MtPre, MtPost, S>
where
    MT: MutatorsTuple<I, S>,
    MtPre: MutatorsTuple<I, S>,
    MtPost: MutatorsTuple<I, S>,
    S: HasRand,
{
    type Mutations = MT;

    /// Get the core mutations (pre/post are handled separately in scheduled_mutate)
    fn mutations(&self) -> &Self::Mutations {
        &self.mutations_core
    }

    /// Get the core mutations (mutable)
    fn mutations_mut(&mut self) -> &mut Self::Mutations {
        &mut self.mutations_core
    }
}

impl<I, MT, MtPre, MtPost, S> ScheduledMutator<I, S>
    for FocusScheduledMutator<I, MT, MtPre, MtPost, S>
where
    MT: MutatorsTuple<I, S> + NamedTuple,
    MtPre: MutatorsTuple<I, S> + NamedTuple,
    MtPost: MutatorsTuple<I, S> + NamedTuple,
    S: HasRand,
{
    /// Compute the number of iterations used to apply stacked mutations
    fn iterations(&self, state: &mut S, _: &I) -> u64 {
        1 << (1 + state.rand_mut().below_or_zero(self.max_stack_pow))
    }

    /// Get the next mutation to apply (base implementation)
    fn schedule(&self, _: &mut S, _: &I) -> MutationId {
        panic!("[FocusScheduledMutator] mutations - schedule - should never be used");
    }

    /// New default implementation for mutate.
    /// Implementations must forward `mutate()` to this method
    fn scheduled_mutate(&mut self, state: &mut S, input: &mut I) -> Result<MutationResult, Error> {
        let mut r = MutationResult::Skipped;
        let num = self.iterations(state, input);
        log::debug!(
            "FocusScheduledMutator: num: {}, max_stack_pow: {}",
            num,
            self.max_stack_pow
        );
        // Pre-mutation: schedule exactly once
        // Note: the pre mutations will recognize this stage_idx and there is a certain probability
        // that the mutation won't be applied. However, a payload path will always be chosen and
        // stored in the input metadata for the later, HAVOC, and ReadMessage mutations.
        let idx = self.schedule_pre(state, input);
        log::debug!("FocusScheduledMutator: PRE idx: {}", idx);
        let outcome = self.mutations_pre_mut().get_and_mutate(idx, state, input)?;
        if outcome == MutationResult::Mutated {
            r = MutationResult::Mutated;
        }

        // Core mutations
        for _ in 0..num {
            let idx = self.schedule_core(state, input);
            log::debug!("FocusScheduledMutator: CORE idx: {}", idx);
            let outcome = self
                .mutations_core_mut()
                .get_and_mutate(idx, state, input)?;
            if outcome == MutationResult::Mutated {
                r = MutationResult::Mutated;
            }
        }

        // Post-mutation: schedule exactly once
        // Note: the post mutations will recognize this stage_idx and there is a certain probability
        // that the mutation won't be applied, so we can skip it
        let idx = self.schedule_post(state, input);
        log::debug!("FocusScheduledMutator: POST idx: {}", idx);
        let outcome = self
            .mutations_post_mut()
            .get_and_mutate(idx, state, input)?;
        if outcome == MutationResult::Mutated {
            r = MutationResult::Mutated;
        }

        Ok(r)
    }
}

impl<I, MT, MtPre, MtPost, S> FocusScheduledMutator<I, MT, MtPre, MtPost, S>
where
    MT: MutatorsTuple<I, S> + NamedTuple,
    MtPre: MutatorsTuple<I, S> + NamedTuple,
    MtPost: MutatorsTuple<I, S> + NamedTuple,
    S: HasRand,
{
    /// Create a new [`libafl::mutators::ScheduledMutator`] instance specifying mutations
    pub fn new(mutations_pre: MtPre, mutations_core: MT, mutations_post: MtPost) -> Self {
        FocusScheduledMutator {
            name: Cow::from(format!(
                "FocusScheduledMutator[{};{};{}]",
                mutations_pre.names().join(", "),
                mutations_core.names().join(", "),
                mutations_post.names().join(", ")
            )),
            mutations_core,
            mutations_pre,
            mutations_post,
            max_stack_pow: 7,
            phantom: PhantomData,
        }
    }

    /// Create a new [`libafl::mutators::ScheduledMutator`] instance specifying mutations and the
    /// maximum number of iterations
    // pub fn with_max_stack_pow(mutations_pre:  MtPre, mutations: MT, mutations_post: MtPost,
    // max_stack_pow: u64) -> Self {     FocusScheduledMutator {
    //         name: format!("FocusScheduledMutator[{};{};{}]", mutations_pre.names().join(", "),
    // mutations.names().join(", "), mutations_post.names().join(", ")),         mutations,
    //         mutations_pre,
    //         mutations_post,
    //         max_stack_pow,
    //         phantom: PhantomData,
    //     }
    // }

    /// Get the next core-mutation to apply
    fn schedule_core(&self, state: &mut S, _: &I) -> MutationId {
        debug_assert!(!self.mutations_core.is_empty());
        state
            .rand_mut()
            .below_or_zero(self.mutations_core.len())
            .into()
    }

    /// Get the next pre-mutation to apply
    fn schedule_pre(&self, state: &mut S, _: &I) -> MutationId {
        debug_assert!(!self.mutations_pre.is_empty());
        state
            .rand_mut()
            .below_or_zero(self.mutations_pre.len())
            .into()
    }

    /// Get the next post-mutation to apply
    fn schedule_post(&self, state: &mut S, _: &I) -> MutationId {
        debug_assert!(!self.mutations_post.is_empty());
        state
            .rand_mut()
            .below_or_zero(self.mutations_post.len())
            .into()
    }

    /// Get the pre-mutations (mutable): we use a custom selection instead of the default
    fn mutations_pre_mut(&mut self) -> &mut MtPre {
        &mut self.mutations_pre
    }

    /// Get the core-mutations (mutable): we use a custom selection instead of the default
    fn mutations_core_mut(&mut self) -> &mut MT {
        &mut self.mutations_core
    }

    /// Get the post-mutations (mutable): we use a custom selection instead of the default
    fn mutations_post_mut(&mut self) -> &mut MtPost {
        &mut self.mutations_post
    }

    pub fn mutate(&mut self, state: &mut S, input: &mut I) -> Result<MutationResult, Error> {
        self.scheduled_mutate(state, input)
    }
}

/// A [`Mutator`] that schedules one of the embedded mutations on each call.
pub struct PuffinScheduledMutator<I, MT, S>
where
    I: Input,
    MT: MutatorsTuple<I, S>,
    S: HasRand,
{
    mutations: MT,
    phantom: PhantomData<(I, S)>,
    max_mutations_per_iteration: usize,
}

impl<I, MT, S> Debug for PuffinScheduledMutator<I, MT, S>
where
    I: Input,
    MT: MutatorsTuple<I, S>,
    S: HasRand,
{
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "PuffinScheduledMutator with {} mutations for Input type {}",
            self.mutations.len(),
            core::any::type_name::<I>()
        )
    }
}

impl<I, MT, S> Named for PuffinScheduledMutator<I, MT, S>
where
    I: Input,
    MT: MutatorsTuple<I, S>,
    S: HasRand,
{
    fn name(&self) -> &Cow<'static, str> {
        &Cow::Borrowed("PuffinScheduledMutator")
    }
}

impl<I, MT, S> Mutator<I, S> for PuffinScheduledMutator<I, MT, S>
where
    I: Input,
    MT: MutatorsTuple<I, S>,
    S: HasRand,
{
    #[inline]
    fn mutate(&mut self, state: &mut S, input: &mut I) -> Result<MutationResult, Error> {
        self.scheduled_mutate(state, input)
    }

    fn post_exec(&mut self, _state: &mut S, _new_corpus_id: Option<CorpusId>) -> Result<(), Error> {
        Ok(())
    }
}

impl<I, MT, S> ComposedByMutations for PuffinScheduledMutator<I, MT, S>
where
    I: Input,
    MT: MutatorsTuple<I, S>,
    S: HasRand,
{
    type Mutations = MT;

    /// Get the mutations
    #[inline]
    fn mutations(&self) -> &Self::Mutations {
        &self.mutations
    }

    // Get the mutations (mut)
    #[inline]
    fn mutations_mut(&mut self) -> &mut Self::Mutations {
        &mut self.mutations
    }
}

impl<I, MT, S> ScheduledMutator<I, S> for PuffinScheduledMutator<I, MT, S>
where
    I: Input,
    MT: MutatorsTuple<I, S>,
    S: HasRand,
{
    /// Compute the number of iterations used to apply stacked mutations
    fn iterations(&self, state: &mut S, _: &I) -> u64 {
        state
            .rand_mut()
            .below_or_zero(self.max_mutations_per_iteration) as u64
    }

    /// Get the next mutation to apply
    fn schedule(&self, state: &mut S, _: &I) -> MutationId {
        debug_assert!(!self.mutations().is_empty());
        state
            .rand_mut()
            .below_or_zero(self.mutations().len())
            .into()
    }
}

impl<I, MT, S> PuffinScheduledMutator<I, MT, S>
where
    I: Input,
    MT: MutatorsTuple<I, S>,
    S: HasRand,
{
    #[allow(dead_code)]
    /// Create a new [`PuffinScheduledMutator`] instance specifying mutations
    pub const fn new(mutations: MT, max_mutations_per_iteration: usize) -> Self {
        Self {
            mutations,
            phantom: PhantomData,
            max_mutations_per_iteration,
        }
    }
}

/// Wraps a [`ScheduledMutator`], forcing a FIXED number `n` of stacked inner mutations per input
/// instead of the random `1<<(1+rand(0..7))` = 2..256. Selected via the `DY_STACK` env var.
///
/// Motivation (coverage-hitchhiker effect): the mutational stage applies n mutations at once; if
/// the bundle gains coverage, LibAFL stores ALL n even if only one was responsible. Measured: with
/// the default stacking, ~100% of coverage-gaining inputs also restructure the trace (junk
/// hitchhikers), eroding deep structures (e.g. the bad-switch multi-channel trace). Forcing small n
/// keeps corpus entries clean. Delegates everything to the inner mutator except `iterations()`.
pub struct FixedStackMutator<M> {
    inner: M,
    n: u64,
}

impl<M> FixedStackMutator<M> {
    pub fn new(inner: M, n: u64) -> Self {
        Self { inner, n }
    }
}

impl<M: Named> Named for FixedStackMutator<M> {
    fn name(&self) -> &Cow<'static, str> {
        self.inner.name()
    }
}

impl<M: ComposedByMutations> ComposedByMutations for FixedStackMutator<M> {
    type Mutations = M::Mutations;

    fn mutations(&self) -> &Self::Mutations {
        self.inner.mutations()
    }

    fn mutations_mut(&mut self) -> &mut Self::Mutations {
        self.inner.mutations_mut()
    }
}

impl<I, S, M> Mutator<I, S> for FixedStackMutator<M>
where
    M: ScheduledMutator<I, S>,
    M::Mutations: MutatorsTuple<I, S>,
{
    #[inline]
    fn mutate(&mut self, state: &mut S, input: &mut I) -> Result<MutationResult, Error> {
        self.scheduled_mutate(state, input)
    }

    fn post_exec(&mut self, _state: &mut S, _id: Option<CorpusId>) -> Result<(), Error> {
        Ok(())
    }
}

impl<I, S, M> ScheduledMutator<I, S> for FixedStackMutator<M>
where
    M: ScheduledMutator<I, S>,
    M::Mutations: MutatorsTuple<I, S>,
{
    fn iterations(&self, _state: &mut S, _input: &I) -> u64 {
        self.n
    }

    fn schedule(&self, state: &mut S, input: &I) -> MutationId {
        self.inner.schedule(state, input)
    }
}

/// Wraps a [`ScheduledMutator`], drawing the number of stacked mutations per input from a
/// TRUNCATED-GEOMETRIC distribution concentrated on 1-2 edits instead of AFL's `1<<(1+rand(0..7))`
/// (mean ~36, median 16). AFL's log-uniform stacking suits flat byte inputs where a mutation is
/// cheap/local; for grammar/DY term-tree mutation each edit is semantic and stacking dozens
/// destroys deep structure and stores ~all as coverage hitchhikers (measured: 0% clean
/// coverage-gains).
///
/// Distribution (cap 16): P(1)=0.40, P(2)=0.35, and the remaining 0.25 spread geometrically over
/// n=3..=16 (ratio 1/2). => mean ~2.0, but keeps a light tail so coordinated multi-edit bugs and
/// plateau-escaping big jumps remain reachable. Selected via env `DY_STACK=geo`.
pub struct GeometricStackMutator<M> {
    inner: M,
}

impl<M> GeometricStackMutator<M> {
    pub fn new(inner: M) -> Self {
        Self { inner }
    }
}

impl<M: Named> Named for GeometricStackMutator<M> {
    fn name(&self) -> &Cow<'static, str> {
        self.inner.name()
    }
}

impl<M: ComposedByMutations> ComposedByMutations for GeometricStackMutator<M> {
    type Mutations = M::Mutations;

    fn mutations(&self) -> &Self::Mutations {
        self.inner.mutations()
    }

    fn mutations_mut(&mut self) -> &mut Self::Mutations {
        self.inner.mutations_mut()
    }
}

impl<I, S, M> Mutator<I, S> for GeometricStackMutator<M>
where
    S: HasRand,
    M: ScheduledMutator<I, S>,
    M::Mutations: MutatorsTuple<I, S>,
{
    #[inline]
    fn mutate(&mut self, state: &mut S, input: &mut I) -> Result<MutationResult, Error> {
        self.scheduled_mutate(state, input)
    }

    fn post_exec(&mut self, _state: &mut S, _id: Option<CorpusId>) -> Result<(), Error> {
        Ok(())
    }
}

impl<I, S, M> ScheduledMutator<I, S> for GeometricStackMutator<M>
where
    S: HasRand,
    M: ScheduledMutator<I, S>,
    M::Mutations: MutatorsTuple<I, S>,
{
    fn iterations(&self, state: &mut S, _input: &I) -> u64 {
        // Integer thresholds over [0,100): [0,40)->1, [40,75)->2, else geometric 3..=16.
        let r = state.rand_mut().below_or_zero(100);
        if r < 40 {
            1
        } else if r < 75 {
            2
        } else {
            let mut n: u64 = 3;
            // 0.25 remaining mass spread geometrically (ratio 1/2), capped at 16.
            while n < 16 && state.rand_mut().below_or_zero(2) == 0 {
                n += 1;
            }
            n
        }
    }

    fn schedule(&self, state: &mut S, input: &I) -> MutationId {
        self.inner.schedule(state, input)
    }
}

/// A [`Mutator`] wrapper that, when `enabled`, confines every anchor selection of the inner
/// (stacking) mutator to a single randomly-chosen step for the duration of one mutational stage.
///
/// Rationale: with heavy stacking, a stage's mutations otherwise anchor on *different* steps -- one
/// can improve coverage at step k while another breaks executability at a later step j, yet the
/// whole (broken-tailed) trace is still saved to the corpus because coverage improved (the
/// "coverage hitchhiker" effect). Locking all anchors of a stage to one step makes the coverage
/// gain and any executability break attributable to the same step.
///
/// The lock is applied via [`crate::fuzzer::utils::set_step_lock`], which only affects anchor
/// selection ([`crate::fuzzer::utils::reservoir_sample`]); Global/Step *fan-out* still spreads a
/// mutation's effect across the whole trace, so a Global mutation's effect reaches other steps --
/// only its anchor is confined to the locked step.
pub struct StepLockedStackMutator<PT, M> {
    inner: M,
    enabled: bool,
    phantom: PhantomData<PT>,
}

impl<PT, M> StepLockedStackMutator<PT, M> {
    pub fn new(inner: M, enabled: bool) -> Self {
        Self {
            inner,
            enabled,
            phantom: PhantomData,
        }
    }
}

impl<PT, M: Named> Named for StepLockedStackMutator<PT, M> {
    fn name(&self) -> &Cow<'static, str> {
        self.inner.name()
    }
}

impl<PT, M: ComposedByMutations> ComposedByMutations for StepLockedStackMutator<PT, M> {
    type Mutations = M::Mutations;

    fn mutations(&self) -> &Self::Mutations {
        self.inner.mutations()
    }

    fn mutations_mut(&mut self) -> &mut Self::Mutations {
        self.inner.mutations_mut()
    }
}

impl<S, PT, M> Mutator<Trace<PT>, S> for StepLockedStackMutator<PT, M>
where
    S: HasRand,
    PT: ProtocolTypes,
    M: Mutator<Trace<PT>, S>,
{
    #[inline]
    fn mutate(&mut self, state: &mut S, input: &mut Trace<PT>) -> Result<MutationResult, Error> {
        // a step of the trace or of one of its prior traces, drawn uniformly (without prior
        // trace: the index of a step of the trace, as `below_or_zero(steps.len())`)
        let nsteps = input.total_steps();
        let locked = if self.enabled && nsteps > 0 {
            let index = state.rand_mut().below_or_zero(nsteps);
            input.numbered_steps().nth(index).map(|(number, _)| number)
        } else {
            None
        };
        // Set the lock for the whole inner stacking loop, then restore the previous value.
        let prev = set_step_lock(locked);
        let r = self.inner.mutate(state, input);
        set_step_lock(prev);
        r
    }

    fn post_exec(&mut self, state: &mut S, id: Option<CorpusId>) -> Result<(), Error> {
        self.inner.post_exec(state, id)
    }
}
