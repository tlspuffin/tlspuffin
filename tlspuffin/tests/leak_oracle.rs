//! The leak oracle (`puffin::fuzzer::sanitizer::lsan`) on the PUTs of this binary: a trace that
//! loses memory is an objective, on each path that executes traces, and the seeds lose none.
//!
//! - Positive controls: a leak provoked on purpose, not a bug of a PUT. The PUT is wrapped in a
//!   factory whose agents, when dropped at the end of the trace, allocate a block and lose it
//!   ([`lose_a_block`]): it goes through the same paths as a leak of the library would. The
//!   fuzzer's harness, `execute` ([`ForkedRunner`]) and `execute --outcome` ([`execute_outcome`])
//!   must each end in a crash with LeakSanitizer's report.
//! - Attribution: a block kept where a global reaches it (a library's cache) is no leak; a block
//!   lost by the process before the oracle is armed, or by the trace thread between two traces, or
//!   held only by a thread that a forked child does not have, is not blamed on a trace.
//! - Negative control: every seed of the corpora `default` and `extra`, on every PUT of the binary,
//!   in the fuzzer's harness: no leak. The number of seeds and of LeakSanitizer checks of each PUT
//!   is printed.
//!
//! `harness = false`: libtest runs a test among other threads, and a process armed with several
//! threads leaves the oracle off in its forked children (a thread missing from a child would make
//! its memory look lost). This `main` arms first, alone, as `tlspuffin`'s does.
//!
//! Without the ASan runtime (no build with the `asan` modifier in vendor/), or with
//! `detect_leaks=0`, the oracle is unavailable: the test says so and passes.

use std::io::{Read, Seek};
use std::os::fd::AsRawFd;
use std::process::ExitCode;
use std::sync::Mutex;
use std::time::Duration;

use puffin::agent::{AgentDescriptor, AgentName};
use puffin::algebra::ConcreteMessage;
use puffin::claims::GlobalClaimList;
use puffin::error::Error;
use puffin::execution::{
    run_in_subprocess_raw, ExecutionStatus, ForkedRunner, RawStatus, Runner, TraceRunner,
};
use puffin::fuzzer::harness::harness;
use puffin::fuzzer::sanitizer::lsan::{self, OracleState};
use puffin::outcome::{execute_outcome, Execution, Outcome, LEAK_REPORT_TYPE};
use puffin::protocol::{build_corpus, ProtocolBehavior, ProtocolTypes};
use puffin::put::{Put, PutDescriptor, PutOptions};
use puffin::put_registry::{Factory, PutRegistry};
use puffin::stream::Stream;
use puffin::trace::{ConfigTrace, Spawner, Trace};
use tlspuffin::protocol::{TLSProtocolBehavior, TLSProtocolTypes};
use tlspuffin::put_registry::tls_registry;

type PB = TLSProtocolBehavior;

const NAME: &str = "leak_oracle";

/// The variable that makes this binary run one of the [`scenario`]s instead of the test.
const SCENARIO: &str = "PUFFIN_LEAK_ORACLE_SCENARIO";

/// The PUTs whose library loses memory by itself on legitimate seeds, and why: the negative
/// control skips them (the oracle is no use in their campaigns, see the support matrix).
const LEAKING_LIBRARIES: &[(&str, &str)] = &[];

const TIMEOUT: Duration = Duration::from_secs(120);

fn main() -> ExitCode {
    if let Ok(scenario) = std::env::var(SCENARIO) {
        return run_scenario(&scenario);
    }
    if !selected() {
        return ExitCode::SUCCESS;
    }
    // RUST_LOG=puffin::fuzzer::sanitizer::lsan=debug: where the blocks that make a trace need a
    // check come from (printed with --nocapture)
    let _ = env_logger::builder().is_test(true).try_init();

    // first, while this process has a single thread
    let state = lsan::arm::<PB>().expect("TLS asks for the leak oracle");
    match state {
        OracleState::Armed => {}
        OracleState::Unavailable(why) => {
            println!("{NAME}: skipped, the leak oracle is unavailable here: {why}");
            println!("test result: ok. 0 passed; 0 failed");
            return ExitCode::SUCCESS;
        }
        OracleState::Disabled(why) => {
            println!("{NAME}: FAILED: the leak oracle is disabled in a fresh process: {why}");
            return ExitCode::FAILURE;
        }
    }

    let registry = tls_registry();
    let puts: Vec<String> = registry
        .puts()
        .map(|(name, _)| name.to_string())
        .filter(|name| name != "tcp")
        .collect();
    let Some(put) = puts.first().cloned() else {
        println!("{NAME}: no C PUT in this binary");
        return ExitCode::SUCCESS;
    };

    let mut failures = vec![];
    let mut check = |name: &str, result: Result<String, String>| match result {
        Ok(detail) => println!("{NAME}: {name} ... ok ({detail})"),
        Err(why) => {
            println!("{NAME}: {name} ... FAILED: {why}");
            failures.push(name.to_string());
        }
    };

    check(
        "leak_in_the_fuzzer_harness",
        leak_in_the_fuzzer_harness(&put),
    );
    check("leak_in_execute", leak_in_execute(&put));
    check("leak_in_execute_outcome", leak_in_execute_outcome(&put));
    check("kept_block_is_no_leak", kept_block_is_no_leak(&put));
    check(
        "loss_before_arming_is_not_blamed",
        loss_before_arming_is_not_blamed(),
    );
    check(
        "loss_between_traces_is_not_blamed",
        loss_between_traces_is_not_blamed(&put),
    );
    // last: it leaves a thread behind
    check(
        "memory_of_a_later_thread_is_not_blamed",
        memory_of_a_later_thread_is_not_blamed(&put),
    );
    for put in &puts {
        check(
            &format!("seeds_do_not_leak::{put}"),
            seeds_do_not_leak(&registry, put),
        );
    }

    if failures.is_empty() {
        println!("test result: ok.");
        ExitCode::SUCCESS
    } else {
        println!("test result: FAILED. {failures:?}");
        ExitCode::FAILURE
    }
}

/// Whether libtest's arguments select this test: `--list` lists it, a filter must match its name,
/// `--ignored` selects nothing (it is not ignored).
fn selected() -> bool {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--list") {
        println!("{NAME}: test");
        return false;
    }
    if args.iter().any(|a| a == "--ignored") {
        return false;
    }
    let mut filters = vec![];
    let mut skip_value = false;
    for arg in &args {
        if skip_value {
            skip_value = false;
        } else if matches!(
            arg.as_str(),
            "--test-threads" | "--format" | "--color" | "--skip" | "-Z" | "--logfile"
        ) {
            skip_value = true;
        } else if !arg.starts_with('-') {
            filters.push(arg.as_str());
        }
    }
    filters.is_empty() || filters.iter().any(|f| NAME.contains(f))
}

// -- The leaky PUT --

/// What an agent of a [`LeakyFactory`] does with the block it allocates when it is dropped.
#[derive(Clone, Copy, Debug)]
enum Fate {
    /// Lost: nothing points to it any more
    Lost,
    /// Kept in [`KEPT`], a global that reaches it, as a library's cache would
    Kept,
}

// each block is a heap block of its own, as an entry of a cache: boxed on purpose
#[allow(clippy::vec_box)]
static KEPT: Mutex<Vec<Box<[u8; 64]>>> = Mutex::new(Vec::new());

/// Allocates a block (through the allocator ASan intercepts, as the C libraries do) and loses it
/// or keeps it. Not inlined: the pointer must not stay in a frame that is still live when
/// LeakSanitizer checks.
#[inline(never)]
fn lose_a_block(fate: Fate) {
    let block = Box::new([0x5a_u8; 64]);
    match fate {
        Fate::Lost => {
            std::hint::black_box(Box::into_raw(block));
        }
        Fate::Kept => KEPT.lock().unwrap().push(block),
    }
}

/// A PUT of the registry, whose agents call [`lose_a_block`] when they are dropped.
struct LeakyFactory {
    inner: Box<dyn Factory<PB>>,
    fate: Fate,
}

impl Factory<PB> for LeakyFactory {
    fn create(
        &self,
        agent_descriptor: &AgentDescriptor<<TLSProtocolTypes as ProtocolTypes>::PUTConfig>,
        claims: &GlobalClaimList<<PB as ProtocolBehavior>::Claim>,
        options: &PutOptions,
    ) -> Result<Box<dyn Put<PB>>, Error> {
        Ok(Box::new(LeakyAgent {
            inner: self.inner.create(agent_descriptor, claims, options)?,
            fate: self.fate,
        }))
    }

    fn name(&self) -> String {
        self.inner.name()
    }

    fn versions(&self) -> Vec<(String, String)> {
        self.inner.versions()
    }

    fn supports(&self, capability: &str) -> bool {
        self.inner.supports(capability)
    }

    fn clone_factory(&self) -> Box<dyn Factory<PB>> {
        Box::new(LeakyFactory {
            inner: self.inner.clone_factory(),
            fate: self.fate,
        })
    }

    fn rng_reseed(&self) {
        self.inner.rng_reseed();
    }
}

struct LeakyAgent {
    inner: Box<dyn Put<PB>>,
    fate: Fate,
}

impl Drop for LeakyAgent {
    fn drop(&mut self) {
        lose_a_block(self.fate);
    }
}

impl Stream<PB> for LeakyAgent {
    fn add_to_inbound(&mut self, message: &ConcreteMessage) {
        self.inner.add_to_inbound(message);
    }

    fn take_message_from_outbound(
        &mut self,
        output_flight: &mut Option<<PB as ProtocolBehavior>::OpaqueProtocolMessageFlight>,
    ) -> Result<(), Error> {
        self.inner.take_message_from_outbound(output_flight)
    }
}

impl Put<PB> for LeakyAgent {
    fn progress(&mut self) -> Result<(), Error> {
        self.inner.progress()
    }

    fn reset(&mut self, new_name: AgentName) -> Result<(), Error> {
        self.inner.reset(new_name)
    }

    fn descriptor(&self) -> &AgentDescriptor<<TLSProtocolTypes as ProtocolTypes>::PUTConfig> {
        self.inner.descriptor()
    }

    fn describe_state(&self) -> String {
        self.inner.describe_state()
    }

    fn is_state_successful(&self) -> bool {
        self.inner.is_state_successful()
    }

    fn shutdown(&mut self) -> String {
        self.inner.shutdown()
    }

    fn version() -> String {
        "leaky".to_string()
    }
}

/// A registry with `put` only, wrapped in a [`LeakyFactory`].
fn leaky_registry(put: &str, fate: Fate) -> PutRegistry<PB> {
    let inner = tls_registry()
        .find_by_id(put)
        .expect("a PUT of the registry")
        .clone_factory();
    PutRegistry::new(
        [(
            put.to_string(),
            Box::new(LeakyFactory { inner, fate }) as Box<dyn Factory<PB>>,
        )],
        PutDescriptor::new(put, PutOptions::empty()),
    )
}

fn runner(registry: PutRegistry<PB>) -> Runner<PB> {
    Runner::new(registry.clone(), Spawner::new(registry))
}

/// A successful seed `put` supports, for the controls: `seed_successful`, else the first other
/// successful seed of its corpus `default` (OpenSSL 1.0.1f has no TLS 1.3: its agents of
/// `seed_successful` cannot be created, and nothing would be judged).
fn successful_trace(put: &str) -> Trace<TLSProtocolTypes> {
    let seeds = build_corpus(
        &tls_registry(),
        &[PutDescriptor::new(put, PutOptions::empty())],
        &["default".to_string()],
    );
    let named = |wanted: &dyn Fn(&str) -> bool| {
        seeds
            .iter()
            .find(|(_, name)| wanted(name.rsplit("::").next().unwrap_or(name)))
            .map(|(trace, _)| trace.clone())
    };
    named(&|name| name == "seed_successful")
        .or_else(|| named(&|name| name.starts_with("seed_successful") && !name.contains("mitm")))
        .unwrap_or_else(|| panic!("{put} supports no successful seed of the corpus `default`"))
}

/// Runs `f` in a forked child whose stderr is captured; the child exits with 0 if `f` returns.
fn in_child(f: impl FnOnce()) -> Result<(RawStatus, String), String> {
    let mut stderr_file = tempfile::tempfile().map_err(|e| e.to_string())?;
    let status = run_in_subprocess_raw(
        || {
            // SAFETY: duplicates a file descriptor this child owns onto stderr
            unsafe { libc::dup2(stderr_file.as_raw_fd(), libc::STDERR_FILENO) };
            f();
            std::process::exit(0);
        },
        TIMEOUT,
    )
    .map_err(|e| e.to_string())?;
    let mut stderr = String::new();
    let _ = stderr_file.rewind();
    let _ = stderr_file.read_to_string(&mut stderr);
    Ok((status, stderr))
}

const LSAN_ERROR: &str = "ERROR: LeakSanitizer: detected memory leaks";

// -- Positive controls --

/// The fuzzer's harness (the InProcessExecutor of a client): a leak aborts after LSan's report.
fn leak_in_the_fuzzer_harness(put: &str) -> Result<String, String> {
    let registry = leaky_registry(put, Fate::Lost);
    let descriptor = PutDescriptor::new(put, PutOptions::empty());
    let trace = successful_trace(put);
    let (status, stderr) = in_child(|| {
        harness::<PB>(&registry, &descriptor, &trace);
    })?;
    if status != RawStatus::Signaled("SIGABRT".into()) || !stderr.contains(LSAN_ERROR) {
        return Err(format!(
            "expected an abort after LeakSanitizer's report, got {status:?} (report: {})",
            stderr.contains(LSAN_ERROR)
        ));
    }
    Ok(format!("{put}: SIGABRT after LeakSanitizer's report"))
}

/// `execute`: the forked child of a [`ForkedRunner`] crashes.
fn leak_in_execute(put: &str) -> Result<String, String> {
    let runner = runner(leaky_registry(put, Fate::Lost));
    let forked = ForkedRunner::new(&runner).with_timeout(TIMEOUT);
    match forked.execute(successful_trace(put), &mut 0) {
        Ok(ExecutionStatus::Crashed) => Ok(format!("{put}: crashed")),
        other => Err(format!("expected a crash, got {other:?}")),
    }
}

/// `execute --outcome`: a crash whose ASan report is a memory leak.
fn leak_in_execute_outcome(put: &str) -> Result<String, String> {
    let runner = runner(leaky_registry(put, Fate::Lost));
    let report = outcome_of(&runner, successful_trace(put))?;
    match &report.0 {
        Outcome::Crash {
            signal: Some(signal),
            asan: Some(asan),
            ..
        } if signal == "SIGABRT" && asan.kind == LEAK_REPORT_TYPE => Ok(format!(
            "{put}: {} (frames: {})",
            report.0,
            asan.frames.join(" < ")
        )),
        other => Err(format!("expected a memory-leak crash, got {other}")),
    }
}

fn outcome_of(
    runner: &Runner<PB>,
    trace: Trace<TLSProtocolTypes>,
) -> Result<(Outcome, String), String> {
    execute_outcome(
        runner,
        &[Execution {
            trace,
            config: ConfigTrace::default(),
        }],
        TIMEOUT,
    )
    .map(|report| (report.outcome, report.stderr))
    .map_err(|e| e.to_string())
}

// -- Attribution --

/// A block a global reaches, as a library's cache: no objective. LeakSanitizer does check (the
/// block survives the trace), and finds it reachable.
fn kept_block_is_no_leak(put: &str) -> Result<String, String> {
    let runner = runner(leaky_registry(put, Fate::Kept));
    match outcome_of(&runner, successful_trace(put))? {
        (Outcome::None, _) => Ok(format!("{put}: no objective")),
        (other, stderr) => Err(format!("expected no objective, got {other}\n{stderr}")),
    }
}

/// A block lost before the oracle is armed: the oracle stays off in that process (it would blame
/// the first trace for it). In a process of its own: this one is already armed.
fn loss_before_arming_is_not_blamed() -> Result<String, String> {
    let output = std::process::Command::new(std::env::current_exe().map_err(|e| e.to_string())?)
        .env(SCENARIO, "lost-before-arming")
        .output()
        .map_err(|e| e.to_string())?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    if output.status.success() && stdout.contains("state: disabled (memory was lost") {
        Ok("disabled, as expected".into())
    } else {
        Err(format!(
            "{}: {stdout}{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        ))
    }
}

/// A block the trace thread loses between two traces (the fuzzer's own code): ignored. The trace
/// keeps a block too, so that LeakSanitizer checks.
fn loss_between_traces_is_not_blamed(put: &str) -> Result<String, String> {
    let registry = leaky_registry(put, Fate::Kept);
    let descriptor = PutDescriptor::new(put, PutOptions::empty());
    let trace = successful_trace(put);
    let (status, stderr) = in_child(|| {
        lose_a_block(Fate::Lost);
        harness::<PB>(&registry, &descriptor, &trace);
    })?;
    if status == RawStatus::Exited(0) && !stderr.contains(LSAN_ERROR) {
        Ok(format!("{put}: no objective"))
    } else {
        Err(format!("expected no objective, got {status:?}\n{stderr}"))
    }
}

/// A block held only by a thread started after the oracle was armed (as LibAFL's TUI thread before
/// the launcher forks): a forked child does not have the thread, and must not blame a trace for the
/// block. The trace keeps a block, so that LeakSanitizer checks.
fn memory_of_a_later_thread_is_not_blamed(put: &str) -> Result<String, String> {
    let (ready, wait) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let held = Box::new([0x33_u8; 256]);
        ready.send(()).unwrap();
        loop {
            std::hint::black_box(&held);
            std::thread::park();
        }
    });
    wait.recv().map_err(|e| e.to_string())?;
    let runner = runner(leaky_registry(put, Fate::Kept));
    match outcome_of(&runner, successful_trace(put))? {
        (Outcome::None, _) => Ok(format!("{put}: no objective")),
        (other, stderr) => Err(format!("expected no objective, got {other}\n{stderr}")),
    }
}

// -- Negative control --

/// Every seed of `default` and `extra` that `put` supports, in the fuzzer's harness, in a child:
/// none leaks, and each was judged.
fn seeds_do_not_leak(registry: &PutRegistry<PB>, put: &str) -> Result<String, String> {
    if let Some((_, why)) = LEAKING_LIBRARIES.iter().find(|(name, _)| *name == put) {
        return Ok(format!("skipped: {why}"));
    }
    let descriptor = PutDescriptor::new(put, PutOptions::empty());
    let seeds = build_corpus(
        registry,
        std::slice::from_ref(&descriptor),
        &["default".to_string(), "extra".to_string()],
    );
    let mut result_file = tempfile::tempfile().map_err(|e| e.to_string())?;
    let (status, stderr) = in_child(|| {
        for (trace, name) in &seeds {
            eprintln!("{NAME}: {put}: {name}");
            harness::<PB>(registry, &descriptor, trace);
        }
        let stats = lsan::stats();
        let _ = std::io::Write::write_all(
            &mut result_file,
            format!("{} {} {}", stats.windows, stats.checks, stats.leaks).as_bytes(),
        );
    })?;
    let mut result = String::new();
    let _ = result_file.rewind();
    let _ = result_file.read_to_string(&mut result);
    if std::env::args().any(|a| a == "--nocapture") {
        print!("{stderr}");
    }
    if status != RawStatus::Exited(0) {
        let last = stderr
            .lines()
            .filter(|l| l.starts_with(NAME))
            .next_back()
            .unwrap_or("");
        return Err(format!(
            "{status:?} during {last} (LeakSanitizer's report: {})\n{stderr}",
            stderr.contains(LSAN_ERROR)
        ));
    }
    let counts: Vec<usize> = result
        .split_whitespace()
        .filter_map(|n| n.parse().ok())
        .collect();
    let [windows, checks, leaks] = counts[..] else {
        return Err(format!("no counts from the child: {result:?}"));
    };
    if windows != seeds.len() || leaks != 0 {
        return Err(format!(
            "{} seeds, {windows} judged, {leaks} leaks",
            seeds.len()
        ));
    }
    Ok(format!(
        "{} seeds judged, {checks} needed a check of LeakSanitizer, no leak",
        seeds.len()
    ))
}

// -- Scenarios, run in a process of their own --

fn run_scenario(scenario: &str) -> ExitCode {
    match scenario {
        "lost-before-arming" => {
            lose_a_block(Fate::Lost);
            // the logs show the oracle's state, and what made a window check
            let _ = env_logger::builder().is_test(true).try_init();
            match lsan::arm::<PB>() {
                Some(state) => println!("state: {state}"),
                None => println!("state: not asked"),
            }
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("unknown scenario {scenario}");
            ExitCode::FAILURE
        }
    }
}
