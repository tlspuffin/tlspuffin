//! Known vulnerabilities at run time: the witnesses of the catalogue entries
//! (`puffin-build/vendors/<vendor>/vulnerabilities.toml`), the state of each bundled PUT, and the
//! generic catalogue test that checks every witness on every PUT of a binary.
//!
//! A witness is a trace written in the DSL of a protocol crate that triggers one entry, registered
//! with `#[puffin::witness("<ID>")]`. The catalogue test runs each witness on each PUT of its
//! vendor that has the entry's capabilities, and checks the outcome against what the PUT's
//! catalogue state says:
//! - where the entry is active and every other active bug with a patch is patched
//!   (`<preset>-only-<ID>`, a `-fix-all` build for an entry without patch, or a preset fixing all
//!   the others), the witness must give an objective matching the entry's oracle (positive
//!   control);
//! - where the entry is patched and so is every other active bug with a patch (`<preset>-fix-all`),
//!   the witness must not give the entry's signature, and any objective must come from a bug that
//!   is still active (negative control);
//! - elsewhere the result is reported, and only warned about, but on a build where every bug with a
//!   patch is patched (a `-fix-all` build, which validation takes as free of the known bugs): there
//!   an objective no active entry explains fails, whichever witness gives it (a bug the catalogue
//!   misses at this version, e.g. one a backported fix brings).
//!
//! An objective that matches another active entry's oracle is an overlap: the witness of X also
//! reaches Y. It is a warning, unless X declares `also_triggers = ["Y"]`; on a build where X is
//! patched, an objective with X's own oracle that Y shares fails unless declared (it would hide a
//! broken patch of X).

use std::any::{Any, TypeId};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::Duration;

pub use puffin_build::catalogue::{
    Catalogue, Entry, LibraryState, Oracle, OracleKind, Status as EntryStatus,
};
use serde::Serialize;

use crate::agent::AgentName;
use crate::execution::Runner;
use crate::outcome::{execute_outcome, matches, Execution, Outcome, Signature};
use crate::protocol::{ProtocolBehavior, ProtocolTypes};
use crate::put::{PutDescriptor, PutOptions};
use crate::put_registry::{Factory, PutRegistry};
use crate::trace::{ConfigTrace, Spawner, Trace};

/// What a witness runs: earlier executions preparing the PUT state (in the same process), then the
/// trace that triggers the bug.
#[derive(Debug, Clone)]
pub struct WitnessRun<PT: ProtocolTypes> {
    pub prelude: Vec<Execution<PT>>,
    pub trace: Trace<PT>,
}

impl<PT: ProtocolTypes> WitnessRun<PT> {
    pub fn new(trace: Trace<PT>) -> Self {
        Self {
            prelude: vec![],
            trace,
        }
    }

    /// The executions of the witness, in order (the outcome is the last one's).
    pub fn executions(&self) -> Vec<Execution<PT>> {
        self.prelude
            .iter()
            .cloned()
            .chain(std::iter::once(Execution {
                trace: self.trace.clone(),
                config: ConfigTrace::default(),
            }))
            .collect()
    }
}

/// Functions that can be witnesses: seeds (`fn(AgentName) -> Trace`, `fn(AgentName, AgentName) ->
/// Trace`) and functions building a [`WitnessRun`] (`fn() -> WitnessRun`).
pub trait IntoWitnessRun<A, PT: ProtocolTypes> {
    fn into_witness_run(self) -> WitnessRun<PT>;
}

impl<PT: ProtocolTypes, F: Fn(AgentName) -> Trace<PT>> IntoWitnessRun<(AgentName,), PT> for F {
    fn into_witness_run(self) -> WitnessRun<PT> {
        WitnessRun::new(self(AgentName::first()))
    }
}

impl<PT: ProtocolTypes, F: Fn(AgentName, AgentName) -> Trace<PT>>
    IntoWitnessRun<(AgentName, AgentName), PT> for F
{
    fn into_witness_run(self) -> WitnessRun<PT> {
        let first = AgentName::first();
        WitnessRun::new(self(first, first.next()))
    }
}

impl<PT: ProtocolTypes, F: Fn() -> WitnessRun<PT>> IntoWitnessRun<(), PT> for F {
    fn into_witness_run(self) -> WitnessRun<PT> {
        self()
    }
}

/// The protocol of a witness function (`TypeId` of its protocol types).
pub fn protocol_of<A, PT: ProtocolTypes + 'static, F: IntoWitnessRun<A, PT>>(_: &F) -> TypeId {
    TypeId::of::<PT>()
}

/// A witness registered with `#[puffin::witness]` (type-erased: one registry for every protocol).
#[derive(Debug)]
pub struct WitnessRegistration {
    /// Id of the catalogue entry
    pub entry: &'static str,
    /// Name of the witness function
    pub name: &'static str,
    /// Module of the witness function
    pub module: &'static str,
    /// PUT capabilities the trace needs besides its entry's
    pub extra_capabilities: &'static [&'static str],
    pub protocol: fn() -> TypeId,
    /// Builds a `Box<WitnessRun<PT>>`
    pub build: fn() -> Box<dyn Any>,
}

#[linkme::distributed_slice]
pub static WITNESSES: [WitnessRegistration];

/// A witness of one protocol.
pub struct Witness<PT: ProtocolTypes> {
    pub entry: &'static str,
    pub name: &'static str,
    pub module: &'static str,
    pub extra_capabilities: &'static [&'static str],
    build: fn() -> Box<dyn Any>,
    _protocol: std::marker::PhantomData<fn() -> PT>,
}

impl<PT: ProtocolTypes + 'static> Witness<PT> {
    pub fn run(&self) -> WitnessRun<PT> {
        *(self.build)()
            .downcast::<WitnessRun<PT>>()
            .expect("witness of another protocol")
    }
}

/// The registered witnesses of a protocol, sorted by entry and name.
pub fn witnesses<PT: ProtocolTypes + 'static>() -> Vec<Witness<PT>> {
    let mut witnesses: Vec<Witness<PT>> = WITNESSES
        .iter()
        .filter(|w| (w.protocol)() == TypeId::of::<PT>())
        .map(|w| Witness {
            entry: w.entry,
            name: w.name,
            module: w.module,
            extra_capabilities: w.extra_capabilities,
            build: w.build,
            _protocol: std::marker::PhantomData,
        })
        .collect();
    witnesses.sort_by_key(|w| (w.entry, w.name, w.module));
    witnesses
}

/// What a bundled PUT knows about the catalogue (see [`Factory::catalogue`]).
#[derive(Debug, Clone)]
pub struct PutCatalogue {
    /// The state of every catalogue entry in the PUT's library (`Err`: the library was built
    /// without catalogue state, or with an unreadable one)
    pub state: Result<LibraryState, String>,
    /// Instrumentation of the library (e.g. "asan", "sancov")
    pub instrumentation: Vec<String>,
}

impl PutCatalogue {
    pub fn from_bundle(state: Option<&str>, instrumentation: &[&str]) -> Self {
        Self {
            state: state
                .ok_or_else(|| {
                    "built without catalogue state (rebuild the vendor library with mk_vendor)"
                        .to_string()
                })
                .and_then(LibraryState::from_toml),
            instrumentation: instrumentation.iter().map(|s| (*s).to_string()).collect(),
        }
    }

    pub fn has_asan(&self) -> bool {
        self.instrumentation.iter().any(|i| i == "asan")
    }
}

/// The catalogues of `vendors`, as in the source tree the binary was built from.
fn load_catalogues(vendors: &[&str]) -> Result<BTreeMap<String, Catalogue>, String> {
    vendors
        .iter()
        .map(|v| {
            Catalogue::load(v)
                .map(|c| ((*v).to_string(), c))
                .map_err(|e| e.to_string())
        })
        .collect()
}

/// The vendors whose C harness is in `<protocol>puffin/harness/` (e.g. "tls": wolfssl, openssl,
/// ...).
pub fn vendors_with_harness(protocol: &str) -> Vec<String> {
    puffin_build::catalogue::vendors()
        .into_iter()
        .filter(|vendor| {
            puffin_build::puffin::project_dir()
                .join(format!("{protocol}puffin/harness/{vendor}"))
                .is_dir()
        })
        .collect()
}

/// The two-way check of witnesses and entries: every entry of `catalogues` has a witness or says
/// why not (`no_witness`), every witness names an entry of `every` (the catalogues of every vendor:
/// a binary with the PUTs of some vendors has the witnesses of all). Returns the problems found.
fn check_witnesses<PT: ProtocolTypes + 'static>(
    catalogues: &BTreeMap<String, Catalogue>,
    every: &BTreeMap<String, Catalogue>,
    witnesses: &[Witness<PT>],
) -> Vec<String> {
    let mut problems = vec![];

    for (vendor, catalogue) in catalogues {
        for (id, entry) in &catalogue.entries {
            let count = witnesses.iter().filter(|w| w.entry == id).count();
            match (&entry.no_witness, count) {
                (None, 0) => problems.push(format!(
                    "{vendor}: {id} has no witness: annotate the trace that triggers it with \
                     #[puffin::witness(\"{id}\")], or give the entry no_witness = \"<reason>\""
                )),
                (Some(_), n) if n > 0 => problems.push(format!(
                    "{vendor}: {id} says no_witness but has {n} witness(es): remove no_witness"
                )),
                _ => (),
            }
        }
    }

    // a witness names an entry of any vendor's catalogue (a binary with the PUTs of some vendors
    // only still has the witnesses of the others)
    for witness in witnesses {
        if !every
            .values()
            .any(|c| c.entries.contains_key(witness.entry))
        {
            problems.push(format!(
                "witness {}::{} names '{}', which is not an entry of the catalogues of {}",
                witness.module,
                witness.name,
                witness.entry,
                every.keys().cloned().collect::<Vec<_>>().join(", ")
            ));
        }
    }

    problems
}

/// The role of a PUT for an entry in the catalogue matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Role {
    /// The entry is active and every other active bug with a patch is patched (the entry's own
    /// `-only-` build, or a `-fix-all` build for an entry without patch): the witness must trigger
    /// it
    Positive,
    /// The entry and every other active bug with a patch are patched: the witness must not trigger
    /// it
    Negative,
    /// Any other PUT: the result is reported, and fails only for an objective no active entry
    /// explains on a build where every bug with a patch is patched (`every_patch_applied`)
    Other,
}

/// The expectation of one witness on one PUT.
#[derive(Debug, Clone, Serialize)]
pub struct Case {
    pub entry: String,
    pub witness: String,
    /// Module of the witness function (two modules may have witnesses of the same name)
    pub module: String,
    pub put: String,
    pub role: Role,
    /// Status of the entry in the PUT
    pub status: String,
}

/// The result of one case on real executions.
#[derive(Debug, Clone, Serialize)]
pub struct CaseResult {
    #[serde(flatten)]
    pub case: Case,
    /// "pass", "fail", "warning", "skipped"
    pub verdict: &'static str,
    pub message: String,
    pub outcomes: Vec<Outcome>,
    /// Active entries the objective's signature matches, other than the witness's own
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub overlaps: Vec<String>,
}

/// How many times a witness runs on a PUT (a positive control passes when one run triggers the bug,
/// a negative one fails when one run does).
pub const RUNS: usize = 3;
pub const TIMEOUT: Duration = Duration::from_secs(30);

/// The cases of the catalogue matrix on the PUTs of `registry`: one per (witness, PUT of the
/// entry's vendor with the capabilities). PUTs without catalogue state give no case (see
/// `state_problems`).
pub fn cases<PB: ProtocolBehavior>(
    registry: &PutRegistry<PB>,
    catalogues: &BTreeMap<String, Catalogue>,
    witnesses: &[Witness<PB::ProtocolTypes>],
) -> Vec<(Case, Result<(), String>)>
where
    PB::ProtocolTypes: 'static,
{
    let mut cases = vec![];
    let mut puts: Vec<(&str, &dyn Factory<PB>)> = registry.puts().collect();
    puts.sort_by_key(|(name, _)| *name);

    // a witness runs on the PUTs of every vendor whose catalogue has its entry (a CVE of a protocol
    // may be in several vendors' catalogues)
    for (witness, catalogue) in witnesses.iter().flat_map(|w| {
        catalogues
            .values()
            .filter(|c| c.entries.contains_key(w.entry))
            .map(move |c| (w, c))
    }) {
        let entry = &catalogue.entries[witness.entry];

        for (name, factory) in &puts {
            let Some(put) = factory.catalogue() else {
                continue;
            };
            let Ok(state) = &put.state else { continue };
            if state.vendor != catalogue.vendor {
                continue;
            }

            let missing: Vec<&str> = entry
                .capabilities
                .iter()
                .map(String::as_str)
                .chain(witness.extra_capabilities.iter().copied())
                .filter(|c| !factory.supports(c))
                .collect();
            if !missing.is_empty() {
                continue;
            }

            let status = state
                .status(witness.entry)
                .map_or_else(|| "unknown".into(), |s| s.to_string());
            // where the witness is known not to reach the bug, nothing is decided from its outcome
            let role = if entry.witness_reaches(&state.version) {
                role(state, catalogue, witness.entry)
            } else {
                Role::Other
            };
            let case = Case {
                entry: witness.entry.into(),
                witness: witness.name.into(),
                module: witness.module.into(),
                put: (*name).to_string(),
                role,
                status,
            };

            let runnable = if entry.oracle.as_ref().is_some_and(|o| o.asan.is_some())
                && !put.has_asan()
            {
                Err(
                    "the oracle needs AddressSanitizer, which this PUT is built without"
                        .to_string(),
                )
            } else if state.entries.get(witness.entry).map(|e| e.hash.as_str())
                != catalogue.build_hash(witness.entry)
            {
                Err(format!(
                    "the PUT was built with another version of {} (affected versions, options or patches): rebuild it",
                    witness.entry
                ))
            } else {
                Ok(())
            };
            cases.push((case, runnable));
        }
    }
    cases
}

/// The role of a PUT for entry `id`, from the PUT's catalogue state (its entries the catalogue
/// still has): positive where the entry is active, every other active bug with a patch is patched,
/// and the entry has a patch at this version, or none at all (an entry without patch is checked on
/// the `-fix-all` build of its reference); negative where the entry is patched and so is every
/// other active bug with a patch; other elsewhere (an entry with patches but none at this version
/// included: nothing isolates it there).
pub fn role(state: &LibraryState, catalogue: &Catalogue, id: &str) -> Role {
    let others_with_patch_fixed = state
        .entries
        .iter()
        .filter(|(other, _)| catalogue.entries.contains_key(*other))
        .all(|(other, e)| other == id || e.state != EntryStatus::Active || !state.patchable(other));
    let isolated = state.patchable(id)
        || catalogue
            .entries
            .get(id)
            .is_some_and(|e| e.patches.is_empty());
    match state.status(id) {
        Some(EntryStatus::Active) if others_with_patch_fixed && isolated => Role::Positive,
        Some(EntryStatus::Fixed) if others_with_patch_fixed => Role::Negative,
        _ => Role::Other,
    }
}

/// Whether every bug with a patch at this version is patched in the PUT (a `-fix-all` build, or a
/// preset fixing them all): the build validation takes as free of the known bugs that have a
/// patch, where an objective no active entry explains is a bug the catalogue does not know there.
pub fn every_patch_applied(state: &LibraryState, catalogue: &Catalogue) -> bool {
    state
        .entries
        .iter()
        .filter(|(other, _)| catalogue.entries.contains_key(*other))
        .all(|(other, e)| e.state != EntryStatus::Active || !state.patchable(other))
}

/// Problems with the catalogue state of the PUTs of a binary (missing state, state of another
/// catalogue revision). Every PUT but the TCP one has a catalogue state: a factory that leaves
/// [`Factory::catalogue`] to its default would otherwise drop out of the catalogue test silently.
fn state_problems<PB: ProtocolBehavior>(
    registry: &PutRegistry<PB>,
    catalogues: &BTreeMap<String, Catalogue>,
) -> Vec<String> {
    let mut problems = vec![];
    for (name, factory) in registry.puts() {
        let Some(put) = factory.catalogue() else {
            if name != crate::put_registry::TCP_PUT {
                problems.push(format!(
                    "PUT {name}: no catalogue state (its Factory::catalogue() returns None)"
                ));
            }
            continue;
        };
        match &put.state {
            Err(e) => problems.push(format!("PUT {name}: {e}")),
            Ok(state) => {
                if !catalogues.contains_key(&state.vendor) {
                    problems.push(format!(
                        "PUT {name}: vendor '{}' has no catalogue in this tree",
                        state.vendor
                    ));
                } else if let Some(catalogue) = catalogues.get(&state.vendor) {
                    let stale: Vec<&str> = catalogue
                        .entries
                        .keys()
                        .filter(|id| {
                            state.entries.get(*id).map(|e| e.hash.as_str())
                                != catalogue.build_hash(id)
                        })
                        .map(String::as_str)
                        .collect();
                    if !stale.is_empty() {
                        problems.push(format!(
                            "PUT {name}: built with another version of {} (affected versions, options or patches: rebuild it with mk_vendor)",
                            stale.join(", ")
                        ));
                    }
                    let gone: Vec<&str> = state
                        .entries
                        .keys()
                        .filter(|id| !catalogue.entries.contains_key(*id))
                        .map(String::as_str)
                        .collect();
                    if !gone.is_empty() {
                        problems.push(format!(
                            "PUT {name}: built with entries the catalogue no longer has, {} (removed or renamed: rebuild it with mk_vendor)",
                            gone.join(", ")
                        ));
                    }
                }
            }
        }
    }
    problems
}

/// Run one case: the witness `runs` times on its PUT (with the entry's PUT options), then judge the
/// outcomes.
fn run_case<PB: ProtocolBehavior>(
    registry: &PutRegistry<PB>,
    catalogues: &BTreeMap<String, Catalogue>,
    witness: &Witness<PB::ProtocolTypes>,
    case: &Case,
    runs: usize,
) -> CaseResult
where
    PB::ProtocolTypes: 'static,
{
    let factory = registry
        .find_by_id(&case.put)
        .expect("case of an unknown PUT");
    let put = factory
        .catalogue()
        .expect("case of a PUT outside the catalogue");
    let state = put.state.as_ref().expect("case of a PUT without state");
    let catalogue = catalogues
        .get(&state.vendor)
        .expect("case of a PUT of a vendor without catalogue");
    let entry = &catalogue.entries[witness.entry];
    // the entries that can show up in these executions: the PUT has their capabilities and the
    // executions run with their PUT options (the witness's entry's)
    let reachable: BTreeSet<String> = catalogue
        .entries
        .iter()
        .filter(|(_, e)| e.capabilities.iter().all(|c| factory.supports(c)))
        .filter(|(_, e)| {
            e.put_options
                .iter()
                .all(|(k, v)| entry.put_options.get(k) == Some(v))
        })
        .map(|(id, _)| id.clone())
        .collect();

    let options: Vec<(&str, &str)> = entry
        .put_options
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let mut registry = registry.clone();
    if let Err(e) = registry.set_default(PutDescriptor::new(
        case.put.clone(),
        PutOptions::from(options),
    )) {
        return result(case, "fail", e, vec![], vec![]);
    }
    let runner = Runner::new(registry.clone(), Spawner::new(registry));
    let executions = witness.run().executions();

    let mut outcomes = vec![];
    for _ in 0..runs {
        match execute_outcome(&runner, &executions, TIMEOUT) {
            Ok(report) => {
                let triggered = report.outcome.signature().is_some_and(|s| {
                    entry
                        .oracle
                        .as_ref()
                        .is_some_and(|o| matches(o, &s, put.has_asan()))
                });
                outcomes.push(report.outcome);
                // a positive control needs one trigger, a negative one fails on the first
                if triggered {
                    break;
                }
            }
            Err(e) => outcomes.push(Outcome::setup_error(e.to_string())),
        }
    }

    judge(
        case,
        entry,
        catalogue,
        state,
        &reachable,
        put.has_asan(),
        outcomes,
    )
}

fn result(
    case: &Case,
    verdict: &'static str,
    message: String,
    outcomes: Vec<Outcome>,
    overlaps: Vec<String>,
) -> CaseResult {
    CaseResult {
        case: case.clone(),
        verdict,
        message,
        outcomes,
        overlaps,
    }
}

/// The active entries (other than `id`), reachable in the executions (see `run_case`), whose
/// oracle the signature matches.
fn explained_by(
    catalogue: &Catalogue,
    state: &LibraryState,
    reachable: &BTreeSet<String>,
    id: &str,
    signature: &Signature,
    asan: bool,
) -> Vec<String> {
    catalogue
        .entries
        .iter()
        .filter(|(other, _)| *other != id && state.status(other) == Some(EntryStatus::Active))
        .filter(|(other, _)| reachable.contains(*other))
        .filter(|(_, e)| {
            e.oracle
                .as_ref()
                .is_some_and(|o| matches(o, signature, asan))
        })
        .map(|(other, _)| other.clone())
        .collect()
}

/// Judge the outcomes of a witness on a PUT.
fn judge(
    case: &Case,
    entry: &Entry,
    catalogue: &Catalogue,
    state: &LibraryState,
    reachable: &BTreeSet<String>,
    asan: bool,
    outcomes: Vec<Outcome>,
) -> CaseResult {
    let id = case.entry.as_str();
    let Some(oracle) = &entry.oracle else {
        return result(
            case,
            "fail",
            format!("{id} has a witness but no oracle"),
            outcomes,
            vec![],
        );
    };
    let active = state.status(id) == Some(EntryStatus::Active);

    let own = outcomes
        .iter()
        .find(|o| o.signature().is_some_and(|s| matches(oracle, &s, asan)));
    let objective = outcomes.iter().find(|o| o.is_objective());
    let overlaps: Vec<String> = objective
        .and_then(super::outcome::Outcome::signature)
        .map(|s| explained_by(catalogue, state, reachable, id, &s, asan))
        .unwrap_or_default();
    // every objective of the executions, with the other active entries that explain it: the first
    // one none explains decides, whichever execution gave it
    let explained: Vec<(&Outcome, Vec<String>)> = outcomes
        .iter()
        .filter(|o| o.is_objective())
        .map(|o| {
            let by = o
                .signature()
                .map(|s| explained_by(catalogue, state, reachable, id, &s, asan))
                .unwrap_or_default();
            (o, by)
        })
        .collect();
    let unexplained = explained
        .iter()
        .find(|(_, by)| by.is_empty())
        .map(|(o, _)| *o);
    let all_overlaps: Vec<String> = {
        let mut all: Vec<String> = explained
            .iter()
            .flat_map(|(_, by)| by.iter().cloned())
            .collect();
        all.sort();
        all.dedup();
        all
    };
    // no execution of the trace ran to an outcome (timeouts, failures before the trace): the
    // witness shows nothing
    let no_evidence = !outcomes.iter().any(Outcome::ran);
    let declared = |others: &[String]| others.iter().all(|o| entry.also_triggers.contains(o));
    let describe = |o: Option<&Outcome>| {
        o.map(std::string::ToString::to_string)
            .or_else(|| outcomes.last().map(std::string::ToString::to_string))
            .unwrap_or_else(|| "no execution".into())
    };

    match case.role {
        Role::Positive => match (own, objective) {
            // an active entry with the same signature: the witness may have triggered it as well
            (Some(o), _) => {
                let also = o
                    .signature()
                    .map(|s| explained_by(catalogue, state, reachable, id, &s, asan))
                    .unwrap_or_default();
                let message = if also.is_empty() {
                    format!("triggers {id}: {o}")
                } else {
                    format!("triggers {id}: {o} (the signature of {} too)", also.join(", "))
                };
                result(case, "pass", message, outcomes.clone(), also)
            }
            (None, Some(o)) => result(
                case,
                "fail",
                format!(
                    "{id} is active here and every other bug with a patch is patched, but its witness gives {o}, \
                     not its oracle ({oracle}){}",
                    if overlaps.is_empty() {
                        String::new()
                    } else {
                        format!("; it matches {}", overlaps.join(", "))
                    }
                ),
                outcomes.clone(),
                overlaps,
            ),
            (None, None) => result(
                case,
                "fail",
                format!(
                    "{id} is active here and every other bug with a patch is patched, but its witness does not \
                     trigger it ({})",
                    describe(None)
                ),
                outcomes.clone(),
                vec![],
            ),
        },
        Role::Negative => match (unexplained, objective) {
            (Some(o), _) if o.signature().is_some_and(|s| matches(oracle, &s, asan)) => result(
                case,
                "fail",
                format!("{id} is patched here, but its witness still gives its signature: {o}"),
                outcomes.clone(),
                vec![],
            ),
            (Some(o), _) => result(
                case,
                "fail",
                format!(
                    "every bug with a patch is patched here, and the witness of {id} gives {o}, which no active \
                     entry explains (an incomplete patch, or a bug missing from the catalogue)"
                ),
                outcomes.clone(),
                vec![],
            ),
            (None, Some(o)) if declared(&all_overlaps) => result(
                case,
                "pass",
                format!("gives {o}: {} (declared in also_triggers)", all_overlaps.join(", ")),
                outcomes.clone(),
                all_overlaps,
            ),
            // its own signature, which active bugs share: its patch may not work, or the witness triggers them too;
            // only an overlap the entry declares (also_triggers) tells, otherwise it would hide a broken patch
            (None, Some(_)) if own.is_some() => result(
                case,
                "fail",
                format!(
                    "{id} is patched here, but its witness still gives its signature ({}), which {} share: a broken patch, \
                     or the witness triggers them too (then declare them in also_triggers)",
                    describe(own),
                    all_overlaps.join(", ")
                ),
                outcomes.clone(),
                all_overlaps,
            ),
            (None, Some(o)) => result(
                case,
                "warning",
                format!(
                    "overlap: the witness of {id} also triggers {} ({o})",
                    all_overlaps.join(", ")
                ),
                outcomes.clone(),
                all_overlaps,
            ),
            (None, None) if no_evidence => result(
                case,
                "fail",
                format!(
                    "{id} is patched here, but no execution of its witness ran to its end ({}): nothing shows \
                     that the patch removes the bug",
                    describe(None)
                ),
                outcomes.clone(),
                vec![],
            ),
            (None, None) => result(case, "pass", format!("{id} patched: {}", describe(None)), outcomes.clone(), vec![]),
        },
        Role::Other => match objective {
            // the witness triggers its own bug where the bug is: as expected
            Some(_) if own.is_some() && active => result(case, "pass", describe(own), outcomes.clone(), vec![]),
            Some(o) => match unexplained {
                None if declared(&all_overlaps) => result(
                    case,
                    "pass",
                    format!("gives {o}: {}", all_overlaps.join(", ")),
                    outcomes.clone(),
                    all_overlaps,
                ),
                None => result(
                    case,
                    "warning",
                    format!(
                        "overlap: the witness of {id} also triggers {} ({o})",
                        all_overlaps.join(", ")
                    ),
                    outcomes.clone(),
                    all_overlaps,
                ),
                // where every bug with a patch is patched, nothing known explains it: the build the
                // bench takes as clean has a bug (a patch that brings one, a wrong affected range)
                Some(u) if every_patch_applied(state, catalogue) => result(
                    case,
                    "fail",
                    format!(
                        "every bug with a patch is patched here, and the witness of {id} ({} here) gives {u}, \
                         which no active entry explains (a patch that brings a bug, or an affected range to \
                         correct)",
                        case.status
                    ),
                    outcomes.clone(),
                    vec![],
                ),
                Some(u) => result(
                    case,
                    "warning",
                    format!(
                        "{id} is {} here, and its witness gives {u}, which no active entry explains (check the \
                         affected range)",
                        case.status
                    ),
                    outcomes.clone(),
                    vec![],
                ),
            },
            None if active && !entry.witness_reaches(&state.version) => result(
                case,
                "pass",
                format!(
                    "{id} is active here, but its witness only reaches it on {} ({})",
                    entry.witness_versions.as_ref().map_or("-", puffin_build::catalogue::VersionRange::as_str),
                    describe(None)
                ),
                outcomes.clone(),
                vec![],
            ),
            None if active => result(
                case,
                "warning",
                format!("{id} is active here, but its witness does not trigger it ({})", describe(None)),
                outcomes.clone(),
                vec![],
            ),
            None if no_evidence => result(
                case,
                "warning",
                format!("no execution of the witness of {id} ran to its end ({})", describe(None)),
                outcomes.clone(),
                vec![],
            ),
            None => result(case, "pass", describe(None), outcomes.clone(), vec![]),
        },
    }
}

impl fmt::Display for CaseResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} on {} ({:?}, {}): {}",
            self.case.entry,
            self.case.witness,
            self.case.put,
            self.case.role,
            self.case.status,
            self.message
        )
    }
}

/// The report of a catalogue check, written as JSON to `$PUFFIN_CATALOGUE_REPORT` when set.
#[derive(Debug, Serialize)]
pub struct Report {
    pub problems: Vec<String>,
    pub results: Vec<CaseResult>,
    pub skipped: Vec<(Case, String)>,
}

impl Report {
    pub fn warnings(&self) -> impl Iterator<Item = &CaseResult> {
        self.results.iter().filter(|r| r.verdict == "warning")
    }

    pub fn failures(&self) -> impl Iterator<Item = &CaseResult> {
        self.results.iter().filter(|r| r.verdict == "fail")
    }

    /// The matrix of results, one line per witness, one column per PUT.
    pub fn matrix(&self) -> String {
        let mut puts: Vec<&str> = self.results.iter().map(|r| r.case.put.as_str()).collect();
        puts.extend(self.skipped.iter().map(|(c, _)| c.put.as_str()));
        puts.sort();
        puts.dedup();
        // a row per witness (two modules may name theirs alike): entry, witness, module
        let mut rows: BTreeMap<(String, String, String), BTreeMap<&str, &str>> = BTreeMap::new();
        for r in &self.results {
            let mark = match (r.verdict, r.case.role) {
                ("fail", _) => "FAIL",
                ("warning", _) if !r.overlaps.is_empty() => "OVERLAP",
                ("warning", _) => "warn",
                (_, _) if r.outcomes.iter().any(super::outcome::Outcome::is_objective) => {
                    "triggers"
                }
                _ => "-",
            };
            rows.entry((
                r.case.entry.clone(),
                r.case.witness.clone(),
                r.case.module.clone(),
            ))
            .or_default()
            .insert(&r.case.put, mark);
        }
        for (c, _) in &self.skipped {
            rows.entry((c.entry.clone(), c.witness.clone(), c.module.clone()))
                .or_default()
                .insert(&c.put, "skipped");
        }
        let mut out = String::new();
        for put in &puts {
            out.push_str(&format!("  {put}\n"));
        }
        for ((entry, witness, _module), cells) in rows {
            out.push_str(&format!("{entry} {witness}:"));
            for put in &puts {
                out.push_str(&format!(" {}", cells.get(put).copied().unwrap_or("")));
            }
            out.push('\n');
        }
        out
    }
}

/// The vendors of the PUTs of `registry` that carry a catalogue state.
pub fn bundled_vendors<PB: ProtocolBehavior>(registry: &PutRegistry<PB>) -> Vec<String> {
    let mut vendors: Vec<String> = registry
        .puts()
        .filter_map(|(_, f)| f.catalogue())
        .filter_map(|c| c.state.ok().map(|s| s.vendor))
        .collect();
    vendors.sort();
    vendors.dedup();
    vendors
}

/// The catalogue check of the PUTs of `registry` (what the catalogue test does, in sequence): the
/// two-way check of witnesses and entries, the catalogue state of each PUT, and every case.
pub fn check<PB: ProtocolBehavior>(
    registry: &PutRegistry<PB>,
    vendors: &[&str],
) -> Result<Report, String>
where
    PB::ProtocolTypes: 'static,
{
    let catalogues = load_catalogues(vendors)?;
    let every_vendor = puffin_build::catalogue::vendors();
    let every = load_catalogues(&every_vendor.iter().map(String::as_str).collect::<Vec<_>>())?;
    let witnesses = witnesses::<PB::ProtocolTypes>();
    let mut report = Report {
        problems: check_witnesses(&catalogues, &every, &witnesses),
        results: vec![],
        skipped: vec![],
    };
    report
        .problems
        .extend(state_problems(registry, &catalogues));
    for (case, runnable) in cases(registry, &catalogues, &witnesses) {
        if let Err(reason) = runnable {
            report.skipped.push((case, reason))
        } else {
            let witness = witnesses
                .iter()
                .find(|w| {
                    w.entry == case.entry && w.module == case.module && w.name == case.witness
                })
                .expect("case of an unknown witness");
            report
                .results
                .push(run_case(registry, &catalogues, witness, &case, RUNS));
        }
    }
    Ok(report)
}

/// The state of one PUT, as listed by `catalogue --json`.
#[derive(Debug, Serialize)]
pub struct PutListing {
    pub put: String,
    pub instrumentation: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<LibraryState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// One witness, as listed by `catalogue --json`.
#[derive(Debug, Serialize)]
pub struct WitnessListing {
    pub entry: String,
    pub name: String,
    pub module: String,
    pub extra_capabilities: Vec<String>,
}

/// What a binary knows about the catalogue: its PUTs' states and its witnesses.
pub fn listing<PB: ProtocolBehavior>(
    registry: &PutRegistry<PB>,
) -> (Vec<PutListing>, Vec<WitnessListing>)
where
    PB::ProtocolTypes: 'static,
{
    let mut puts: Vec<PutListing> = registry
        .puts()
        .filter_map(|(name, f)| f.catalogue().map(|c| (name.to_string(), c)))
        .map(|(put, c)| PutListing {
            put,
            instrumentation: c.instrumentation,
            error: c.state.as_ref().err().cloned(),
            state: c.state.ok(),
        })
        .collect();
    puts.sort_by(|a, b| a.put.cmp(&b.put));
    let witnesses = witnesses::<PB::ProtocolTypes>()
        .iter()
        .map(|w| WitnessListing {
            entry: w.entry.into(),
            name: w.name.into(),
            module: w.module.into(),
            extra_capabilities: w
                .extra_capabilities
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        })
        .collect();
    (puts, witnesses)
}

/// The generic catalogue test of a protocol crate (a test target with `harness = false`):
///
/// ```ignore
/// fn main() -> std::process::ExitCode {
///     puffin::catalogue::test_main(tlspuffin::put_registry::tls_registry, &["wolfssl", "openssl"])
/// }
/// ```
///
/// One test checks the witnesses against the catalogues (it needs no PUT), one checks that the
/// binary has a PUT in the catalogue, one per PUT checks its catalogue state, and one per (witness,
/// PUT) runs the witness ([`cases`]). The usual test arguments apply (filter, `--list`, ...).
pub fn test_main<PB: ProtocolBehavior + 'static>(
    registry: fn() -> PutRegistry<PB>,
    vendors: &[&str],
) -> std::process::ExitCode
where
    PB::ProtocolTypes: 'static,
{
    test_main_with(registry, vendors, true)
}

/// Why the catalogue test would check no PUT, if the binary has none in the catalogue.
fn no_catalogued_put<PB: ProtocolBehavior>(registry: &PutRegistry<PB>) -> Option<String> {
    let names: Vec<&str> = registry.puts().map(|(name, _)| name).collect();
    if registry
        .puts()
        .any(|(_, factory)| factory.catalogue().is_some())
    {
        None
    } else {
        Some(format!(
            "no PUT of this binary is in the catalogue (PUTs: {}): no vendor library linked, or \
             Factory::catalogue() not wired; the witnesses ran nowhere",
            if names.is_empty() {
                "none".to_string()
            } else {
                names.join(", ")
            }
        ))
    }
}

/// [`test_main`], and whether the binary must have a PUT in the catalogue (`require_puts`): false
/// for a build that only checks the witnesses against the catalogues, as a build of tlspuffin
/// without its C PUTs (`cputs`).
pub fn test_main_with<PB: ProtocolBehavior + 'static>(
    registry: fn() -> PutRegistry<PB>,
    vendors: &[&str],
    require_puts: bool,
) -> std::process::ExitCode
where
    PB::ProtocolTypes: 'static,
{
    use std::sync::{Arc, Mutex};

    use libtest_mimic::{Arguments, Failed, Trial};

    let mut args = Arguments::from_args();
    // one test at a time unless asked otherwise: each test forks, and forking a process whose other
    // threads hold locks (allocator, logger) can deadlock the child
    if args.test_threads.is_none() {
        args.test_threads = Some(1);
    }
    let catalogues = match load_catalogues(vendors) {
        Ok(c) => Arc::new(c),
        Err(e) => {
            eprintln!("{e}");
            return std::process::ExitCode::FAILURE;
        }
    };
    // a witness names an entry of any vendor's catalogue (see `check`)
    let every_vendor = puffin_build::catalogue::vendors();
    let every = match load_catalogues(&every_vendor.iter().map(String::as_str).collect::<Vec<_>>())
    {
        Ok(c) => Arc::new(c),
        Err(e) => {
            eprintln!("{e}");
            return std::process::ExitCode::FAILURE;
        }
    };
    let witnesses = Arc::new(witnesses::<PB::ProtocolTypes>());
    let report = Arc::new(Mutex::new(Report {
        problems: vec![],
        results: vec![],
        skipped: vec![],
    }));

    let mut trials = vec![];

    {
        let catalogues = catalogues.clone();
        let every = every.clone();
        let witnesses = witnesses.clone();
        let report = report.clone();
        trials.push(Trial::test("catalogue::witnesses", move || {
            let problems = check_witnesses(&catalogues, &every, &witnesses);
            report.lock().unwrap().problems.extend(problems.clone());
            if problems.is_empty() {
                Ok(())
            } else {
                Err(Failed::from(problems.join("\n")))
            }
        }));
    }

    if require_puts {
        let report = report.clone();
        trials.push(Trial::test(
            "catalogue::puts",
            move || match no_catalogued_put(&registry()) {
                None => Ok(()),
                Some(problem) => {
                    report.lock().unwrap().problems.push(problem.clone());
                    Err(Failed::from(problem))
                }
            },
        ));
    }

    {
        let catalogues = catalogues.clone();
        let report = report.clone();
        trials.push(Trial::test("catalogue::put_states", move || {
            let problems = state_problems(&registry(), &catalogues);
            report.lock().unwrap().problems.extend(problems.clone());
            if problems.is_empty() {
                Ok(())
            } else {
                Err(Failed::from(problems.join("\n")))
            }
        }));
    }

    for (case, runnable) in cases(&registry(), &catalogues, &witnesses) {
        let name = format!(
            "{}::{}::{}::{}",
            case.entry, case.module, case.witness, case.put
        );
        let catalogues = catalogues.clone();
        let witnesses = witnesses.clone();
        let report = report.clone();
        let trial = Trial::test(name, move || {
            if let Err(reason) = runnable {
                let fail = reason.contains("rebuild");
                report
                    .lock()
                    .unwrap()
                    .skipped
                    .push((case.clone(), reason.clone()));
                return if fail {
                    Err(Failed::from(reason))
                } else {
                    Ok(())
                };
            }
            let witness = witnesses
                .iter()
                .find(|w| {
                    w.entry == case.entry && w.module == case.module && w.name == case.witness
                })
                .expect("case of an unknown witness");
            let result = run_case(&registry(), &catalogues, witness, &case, RUNS);
            if result.verdict == "warning" {
                eprintln!("warning: {result}");
            }
            let failed = result.verdict == "fail";
            let message = result.to_string();
            report.lock().unwrap().results.push(result);
            if failed {
                Err(Failed::from(message))
            } else {
                Ok(())
            }
        });
        trials.push(trial);
    }

    let conclusion = libtest_mimic::run(&args, trials);

    let report = report.lock().unwrap();
    if !report.results.is_empty() || !report.skipped.is_empty() {
        eprintln!("\ncatalogue matrix:\n{}", report.matrix());
    }
    for warning in report.warnings() {
        eprintln!("warning: {warning}");
    }
    if let Ok(path) = std::env::var("PUFFIN_CATALOGUE_REPORT") {
        if let Err(e) = std::fs::write(&path, serde_json::to_string_pretty(&*report).unwrap()) {
            eprintln!("cannot write the catalogue report to {path}: {e}");
        }
    }

    conclusion.exit_code()
}

#[cfg(test)]
mod tests {
    use puffin_build::catalogue::{PresetInfo, VendorContext};

    use super::*;
    use crate::algebra::test_signature::TestProtocolTypes;
    use crate::outcome::AsanReport;

    const CATALOGUE: &str = r#"
[BUG-A]
summary = "the witness's bug"
category = "memory"
affected = "< 2.0.0"
oracle = { kind = "crash", asan = "heap-buffer-overflow" }

[[BUG-A.patches]]
versions = "< 2.0.0"
files = ["patches/a.patch"]

[BUG-B]
summary = "another bug, without patch"
category = "memory"
affected = "< 2.0.0"
oracle = { kind = "crash", asan = "SEGV" }
no_patch = "none yet"

[BUG-C]
summary = "a bug with a patch for later versions only"
category = "memory"
affected = "< 2.0.0"
oracle = { kind = "crash", asan = "double-free" }

[[BUG-C.patches]]
versions = ">= 1.5.0, < 2.0.0"
files = ["patches/c.patch"]

[BUG-D]
summary = "a bug with the oracle of BUG-A, without patch"
category = "memory"
affected = "< 2.0.0"
oracle = { kind = "crash", asan = "heap-buffer-overflow" }
no_patch = "none yet"
no_witness = "none yet"
"#;

    fn preset(version: &str) -> PresetInfo {
        PresetInfo {
            version: version.into(),
            asan: true,
            fix: vec![],
            options: BTreeMap::from([("asan".to_string(), true)]),
        }
    }

    /// The catalogue above, and the state of its `-fix-all` build of 1.0.0: BUG-A fixed, BUG-B
    /// active (no patch), BUG-C active (a patch for 1.5.0 on only).
    fn fixture() -> (tempfile::TempDir, Catalogue, LibraryState) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("patches")).unwrap();
        for patch in ["a", "c"] {
            std::fs::write(dir.path().join(format!("patches/{patch}.patch")), "patch\n").unwrap();
        }
        let context = VendorContext {
            presets: BTreeMap::from([
                ("lib100".to_string(), preset("1.0.0")),
                ("lib150".to_string(), preset("1.5.0")),
            ]),
            ..VendorContext::default()
        };
        let catalogue = Catalogue::parse("lib", dir.path(), CATALOGUE, &context).unwrap();
        let plan = catalogue
            .plan("1.0.0", &BTreeMap::new(), &["BUG-A".to_string()])
            .unwrap();
        let state = catalogue.library_state("1.0.0", &plan);
        (dir, catalogue, state)
    }

    fn crash(asan: &str) -> Outcome {
        Outcome::Crash {
            signal: Some("SIGABRT".into()),
            exit_code: None,
            asan: Some(AsanReport {
                kind: asan.into(),
                frames: vec![],
            }),
            panic: None,
        }
    }

    /// BUG-A's negative control on the `-fix-all` build, with the entries reachable in its
    /// executions (all of them by default).
    fn negative_with(reachable: &[&str], outcomes: Vec<Outcome>) -> CaseResult {
        let (_dir, catalogue, state) = fixture();
        let case = Case {
            entry: "BUG-A".into(),
            witness: "witness".into(),
            module: "m".into(),
            put: "lib100-fix-all".into(),
            role: Role::Negative,
            status: "fixed".into(),
        };
        let reachable: BTreeSet<String> = reachable.iter().map(|s| (*s).to_string()).collect();
        judge(
            &case,
            catalogue.entry("BUG-A").unwrap(),
            &catalogue,
            &state,
            &reachable,
            true,
            outcomes,
        )
    }

    fn negative(outcomes: Vec<Outcome>) -> CaseResult {
        negative_with(&["BUG-A", "BUG-B", "BUG-C"], outcomes)
    }

    #[test]
    fn a_negative_control_judges_every_objective() {
        // BUG-B explains the first objective, nothing explains the second
        let result = negative(vec![crash("SEGV"), crash("stack-buffer-overflow")]);
        assert_eq!(result.verdict, "fail", "{}", result.message);
        assert!(
            result.message.contains("which no active entry explains"),
            "{}",
            result.message
        );
        // the witness's own signature in a later run
        let result = negative(vec![crash("SEGV"), crash("heap-buffer-overflow")]);
        assert_eq!(result.verdict, "fail", "{}", result.message);
        assert!(
            result.message.contains("still gives its signature"),
            "{}",
            result.message
        );
        // every objective explained: an overlap, not declared in also_triggers
        let result = negative(vec![crash("SEGV"), crash("SEGV")]);
        assert_eq!(result.verdict, "warning", "{}", result.message);
        assert_eq!(result.overlaps, vec!["BUG-B".to_string()]);
    }

    #[test]
    fn a_patched_bug_still_giving_its_signature_fails_unless_the_overlap_is_declared() {
        // BUG-D, active and reachable, has the oracle of BUG-A: the witness of patched BUG-A still
        // gives that signature, which BUG-D explains: a broken patch of BUG-A cannot be
        // told from BUG-D, so it fails
        let all = ["BUG-A", "BUG-B", "BUG-C", "BUG-D"];
        let result = negative_with(&all, vec![crash("heap-buffer-overflow")]);
        assert_eq!(result.verdict, "fail", "{}", result.message);
        assert!(
            result.message.contains("which BUG-D share"),
            "{}",
            result.message
        );
        assert_eq!(result.overlaps, vec!["BUG-D".to_string()]);
        // declared: the witness of BUG-A triggers BUG-D too
        let (_dir, catalogue, state) = fixture();
        let mut entry = catalogue.entry("BUG-A").unwrap().clone();
        entry.also_triggers = vec!["BUG-D".into()];
        let case = Case {
            entry: "BUG-A".into(),
            witness: "witness".into(),
            module: "m".into(),
            put: "lib100-fix-all".into(),
            role: Role::Negative,
            status: "fixed".into(),
        };
        let reachable: BTreeSet<String> = all.iter().map(|s| (*s).to_string()).collect();
        let result = judge(
            &case,
            &entry,
            &catalogue,
            &state,
            &reachable,
            true,
            vec![crash("heap-buffer-overflow")],
        );
        assert_eq!(result.verdict, "pass", "{}", result.message);
        // another bug's signature only (not its own): still an overlap to look at, not a failure
        let result = negative_with(&all, vec![crash("SEGV")]);
        assert_eq!(result.verdict, "warning", "{}", result.message);
    }

    #[test]
    fn only_entries_reachable_in_the_executions_explain_an_objective() {
        // BUG-B cannot show up in these executions (a capability or PUT option they lack): its
        // signature is unexplained, the control fails instead of warning about an overlap
        let result = negative_with(&["BUG-A", "BUG-C"], vec![crash("SEGV")]);
        assert_eq!(result.verdict, "fail", "{}", result.message);
        assert!(result.overlaps.is_empty());
    }

    #[test]
    fn a_negative_control_that_never_ran_its_trace_fails() {
        let result = negative(vec![Outcome::Timeout, Outcome::Timeout, Outcome::Timeout]);
        assert_eq!(result.verdict, "fail", "{}", result.message);
        assert!(
            result
                .message
                .contains("no execution of its witness ran to its end"),
            "{}",
            result.message
        );
        // a failure before the trace (an earlier execution, the fork) shows nothing either
        let result = negative(vec![
            Outcome::setup_error("execution 1 of 2 failed: no handshake"),
            Outcome::Timeout,
        ]);
        assert_eq!(result.verdict, "fail", "{}", result.message);
        // one execution that ran to its end is enough, an error of the trace itself too (the
        // patched library refuses its input)
        let result = negative(vec![Outcome::Timeout, Outcome::None]);
        assert_eq!(result.verdict, "pass", "{}", result.message);
        let result = negative(vec![Outcome::Error {
            message: "error in PUT".into(),
            setup: false,
        }]);
        assert_eq!(result.verdict, "pass", "{}", result.message);
    }

    #[test]
    fn roles_isolate_an_entry_only_where_it_has_a_patch_or_none_at_all() {
        let (_dir, catalogue, state) = fixture();
        // on the -fix-all build of 1.0.0: BUG-A patched, BUG-B without patch (its positive
        // control), BUG-C has a patch, but not at 1.0.0: nothing isolates it here
        assert_eq!(role(&state, &catalogue, "BUG-A"), Role::Negative);
        assert_eq!(role(&state, &catalogue, "BUG-B"), Role::Positive);
        assert_eq!(role(&state, &catalogue, "BUG-C"), Role::Other);

        // an entry of the state the catalogue no longer has does not count
        let mut stale = state.clone();
        let mut gone = stale.entries["BUG-C"].clone();
        gone.state = EntryStatus::Active;
        gone.patches = vec!["0".repeat(64)];
        stale.entries.insert("BUG-GONE".into(), gone);
        assert_eq!(role(&stale, &catalogue, "BUG-A"), Role::Negative);
        assert_eq!(role(&stale, &catalogue, "BUG-B"), Role::Positive);
    }

    /// BUG-A with a patch, BUG-B without, and BUG-E of later versions only (the code of BUG-A's fix
    /// has it there, as CVE-2023-6936 that of CVE-2022-42905's), at 1.0.0 with `fix` fixed.
    fn later_bug(fix: &[&str]) -> (tempfile::TempDir, Catalogue, LibraryState) {
        const LATER: &str = r#"
[BUG-A]
summary = "a bug with a patch"
category = "memory"
affected = "< 2.0.0"
oracle = { kind = "crash", asan = "heap-buffer-overflow" }

[[BUG-A.patches]]
versions = "< 2.0.0"
files = ["patches/a.patch"]

[BUG-B]
summary = "a bug without patch"
category = "memory"
affected = "< 2.0.0"
oracle = { kind = "crash", asan = "SEGV" }
no_patch = "none yet"

[BUG-E]
summary = "a bug of the code of the fix of BUG-A"
category = "memory"
affected = ">= 2.0.0, < 3.0.0"
oracle = { kind = "crash", asan = "use-after-free" }

[[BUG-E.patches]]
versions = ">= 2.0.0, < 3.0.0"
files = ["patches/e.patch"]
"#;
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("patches")).unwrap();
        for patch in ["a", "e"] {
            std::fs::write(dir.path().join(format!("patches/{patch}.patch")), "patch\n").unwrap();
        }
        let context = VendorContext {
            presets: BTreeMap::from([
                ("lib100".to_string(), preset("1.0.0")),
                ("lib200".to_string(), preset("2.0.0")),
            ]),
            ..VendorContext::default()
        };
        let catalogue = Catalogue::parse("lib", dir.path(), LATER, &context).unwrap();
        let fix: Vec<String> = fix.iter().map(|id| (*id).to_string()).collect();
        let plan = catalogue.plan("1.0.0", &BTreeMap::new(), &fix).unwrap();
        let state = catalogue.library_state("1.0.0", &plan);
        (dir, catalogue, state)
    }

    /// The witness of BUG-E on a build of 1.0.0, with every entry reachable.
    fn later_witness(fix: &[&str], put: &str, outcomes: Vec<Outcome>) -> CaseResult {
        let (_dir, catalogue, state) = later_bug(fix);
        assert_eq!(role(&state, &catalogue, "BUG-E"), Role::Other);
        let case = Case {
            entry: "BUG-E".into(),
            witness: "witness".into(),
            module: "m".into(),
            put: put.into(),
            role: Role::Other,
            status: "unaffected".into(),
        };
        let reachable: BTreeSet<String> = ["BUG-A", "BUG-B", "BUG-E"]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        judge(
            &case,
            catalogue.entry("BUG-E").unwrap(),
            &catalogue,
            &state,
            &reachable,
            true,
            outcomes,
        )
    }

    #[test]
    fn an_objective_nothing_explains_fails_where_every_bug_with_a_patch_is_patched() {
        // which builds have every bug with a patch patched: -fix-all, not a plain build
        let (_dir, catalogue, state) = later_bug(&["BUG-A"]);
        assert!(every_patch_applied(&state, &catalogue));
        let (_dir, catalogue, state) = later_bug(&[]);
        assert!(!every_patch_applied(&state, &catalogue));

        // BUG-E does not affect 1.0.0, but its witness crashes the -fix-all build with its
        // signature (BUG-A's patch brought it): the build validation takes as clean is not
        let result = later_witness(&["BUG-A"], "lib100-fix-all", vec![crash("use-after-free")]);
        assert_eq!(result.verdict, "fail", "{}", result.message);
        assert!(
            result
                .message
                .contains("every bug with a patch is patched here")
                && result.message.contains("which no active entry explains"),
            "{}",
            result.message
        );
        // whichever objective nothing explains
        let result = later_witness(
            &["BUG-A"],
            "lib100-fix-all",
            vec![crash("stack-buffer-overflow")],
        );
        assert_eq!(result.verdict, "fail", "{}", result.message);

        // an objective an active entry explains there (BUG-B, without patch): an overlap, as before
        let result = later_witness(&["BUG-A"], "lib100-fix-all", vec![crash("SEGV")]);
        assert_eq!(result.verdict, "warning", "{}", result.message);
        assert_eq!(result.overlaps, vec!["BUG-B".to_string()]);
        // no objective: nothing to say
        let result = later_witness(&["BUG-A"], "lib100-fix-all", vec![Outcome::None]);
        assert_eq!(result.verdict, "pass", "{}", result.message);

        // a build where a bug with a patch is active (BUG-A: the plain build) is not taken as
        // clean: a warning, as before
        let result = later_witness(&[], "lib100", vec![crash("use-after-free")]);
        assert_eq!(result.verdict, "warning", "{}", result.message);
    }

    #[test]
    fn witnesses_are_checked_against_every_catalogue() {
        let (_dir, catalogue, _) = fixture();
        let one = BTreeMap::from([("lib".to_string(), catalogue.clone())]);
        let (_other_dir, other, _) = fixture();
        let mut other = other;
        other.vendor = "other".into();
        other.entries =
            BTreeMap::from([("BUG-OTHER".to_string(), catalogue.entries["BUG-B"].clone())]);
        let every = BTreeMap::from([("lib".to_string(), catalogue), ("other".to_string(), other)]);
        // the entries of `lib` say why they have no witness: only the witnesses matter here
        let names = |problems: Vec<String>| {
            problems
                .into_iter()
                .filter(|p| p.starts_with("witness "))
                .collect::<Vec<_>>()
        };
        fn never_run() -> Box<dyn Any> {
            unreachable!("only registrations are checked")
        }
        let witness_of = |entry: &'static str| Witness::<TestProtocolTypes> {
            entry,
            name: "w",
            module: "m",
            extra_capabilities: &[],
            build: never_run,
            _protocol: std::marker::PhantomData,
        };
        let witnesses = [witness_of("BUG-A"), witness_of("BUG-OTHER")];
        assert!(names(check_witnesses(&one, &every, &witnesses)).is_empty());
        assert_eq!(
            names(check_witnesses(&one, &one, &witnesses)).len(),
            1,
            "BUG-OTHER is unknown to lib alone"
        );
    }

    /// Audit F-06: a factory without catalogue state is reported, and so is a binary without any.
    #[test]
    fn an_unwired_factory_is_a_problem_not_a_silent_skip() {
        use crate::agent::AgentDescriptor;
        use crate::algebra::test_signature::TestProtocolBehavior;
        use crate::claims::GlobalClaimList;
        use crate::error::Error;
        use crate::protocol::ProtocolTypes;
        use crate::put::{Put, PutDescriptor, PutOptions};
        use crate::put_registry::Factory;

        struct UnwiredPutFactory;
        impl Factory<TestProtocolBehavior> for UnwiredPutFactory {
            fn create(
                &self,
                _desc: &AgentDescriptor<<TestProtocolTypes as ProtocolTypes>::PUTConfig>,
                _claims: &GlobalClaimList<<TestProtocolBehavior as ProtocolBehavior>::Claim>,
                _options: &PutOptions,
            ) -> Result<Box<dyn Put<TestProtocolBehavior>>, Error> {
                unreachable!()
            }

            fn name(&self) -> String {
                "lib100".into()
            }

            fn versions(&self) -> Vec<(String, String)> {
                vec![("lib".into(), "1.0.0".into())]
            }

            fn supports(&self, _capability: &str) -> bool {
                true
            }

            fn clone_factory(&self) -> Box<dyn Factory<TestProtocolBehavior>> {
                Box::new(UnwiredPutFactory)
            }
            // Deliberately relies on the default `Factory::catalogue() -> None`.
        }

        let (_dir, catalogue, _) = fixture();
        let catalogues = BTreeMap::from([("lib".to_string(), catalogue)]);
        fn never_run() -> Box<dyn Any> {
            unreachable!()
        }
        let witnesses = [Witness::<TestProtocolTypes> {
            entry: "BUG-A",
            name: "w",
            module: "m",
            extra_capabilities: &[],
            build: never_run,
            _protocol: std::marker::PhantomData,
        }];
        let reg = PutRegistry::new(
            [(
                "lib100".to_string(),
                Box::new(UnwiredPutFactory) as Box<dyn Factory<TestProtocolBehavior>>,
            )],
            PutDescriptor::new("lib100", PutOptions::default()),
        );
        // audit F-06: the unwired PUT runs no witness, but its state check and the binary's check
        // fail
        assert!(cases(&reg, &catalogues, &witnesses).is_empty());
        let problems = state_problems(&reg, &catalogues);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("lib100"), "{problems:?}");
        assert!(no_catalogued_put(&reg).is_some_and(|p| p.contains("lib100")));
    }
}
