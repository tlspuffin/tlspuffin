use std::fmt::{Debug, Display};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::sys::signal::{kill, Signal};
use nix::sys::wait::WaitStatus::{self, Exited, Signaled};
use nix::sys::wait::{waitpid, WaitPidFlag};
use nix::unistd::{fork, ForkResult, Pid};

use crate::error::Error;
use crate::fuzzer::sanitizer::lsan::{self, abort_on_leak, LeakWindow};
use crate::protocol::{ProtocolBehavior, ProtocolTypes};
use crate::put_registry::PutRegistry;
use crate::trace::{ConfigTrace, Spawner, Trace, TraceContext};

pub trait TraceRunner: Sized {
    type PB: ProtocolBehavior;
    type R;
    type E: Display;

    fn execute<T>(self, trace: T, executed_until: &mut usize) -> Result<Self::R, Self::E>
    where
        T: AsRef<Trace<<Self::PB as ProtocolBehavior>::ProtocolTypes>>,
    {
        Self::execute_config(self, trace, ConfigTrace::default(), executed_until)
    }

    fn execute_config<T>(
        self,
        trace: T,
        config_trace: ConfigTrace,
        executed_until: &mut usize,
    ) -> Result<Self::R, Self::E>
    where
        Self: Sized,
        T: AsRef<Trace<<Self::PB as ProtocolBehavior>::ProtocolTypes>>;
}

#[derive(Debug, Clone)]
pub struct Runner<PB: ProtocolBehavior> {
    pub registry: PutRegistry<PB>,
    spawner: Spawner<PB>,
}

impl<PB: ProtocolBehavior> Runner<PB> {
    pub fn new(registry: impl Into<PutRegistry<PB>>, spawner: impl Into<Spawner<PB>>) -> Self {
        Self {
            registry: registry.into(),
            spawner: spawner.into(),
        }
    }
}

impl<PB: ProtocolBehavior> TraceRunner for &Runner<PB> {
    type E = Error;
    type PB = PB;
    type R = TraceContext<Self::PB>;

    fn execute_config<T>(
        self,
        trace: T,
        config_trace: ConfigTrace,
        executed_until: &mut usize,
    ) -> Result<Self::R, Self::E>
    where
        T: AsRef<Trace<<Self::PB as ProtocolBehavior>::ProtocolTypes>>,
    {
        if config_trace.with_reseed {
            // We reseed all PUTs before executing a trace!
            self.registry.determinism_reseed_all_factories();
        }

        let mut ctx = TraceContext::new_config(self.spawner.clone(), config_trace);
        trace
            .as_ref()
            .execute(&mut ctx, &mut 0, config_trace.check_security_violation)
            .map_err(|e| {
                *executed_until = ctx.executed_until;
                e
            })?;
        *executed_until = ctx.executed_until;
        Ok(ctx)
    }
}

/// A [`Runner`] that logs, after each execution, how far the trace ran and the final state of each
/// of its agents: whether its PUT counts it as successful, the PUT's description of the state, and
/// what it did, if its protocol can tell ([`crate::put::Put::describe_outcome`]) (`execute`). It
/// logs also when the trace fails, and where the execution runs, in the child of a [`ForkedRunner`]
/// too. "Successful" is the PUT's own criterion (`Put::is_state_successful`), which a trace need
/// not reach: a seed may be designed to end elsewhere, the protocol's tests say where.
#[derive(Debug)]
pub struct ReportingRunner<'a, PB: ProtocolBehavior> {
    runner: &'a Runner<PB>,
}

impl<'a, PB: ProtocolBehavior> ReportingRunner<'a, PB> {
    pub fn new(runner: &'a Runner<PB>) -> Self {
        Self { runner }
    }
}

impl<PB: ProtocolBehavior> Clone for ReportingRunner<'_, PB> {
    fn clone(&self) -> Self {
        Self::new(self.runner)
    }
}

impl<PB: ProtocolBehavior> TraceRunner for ReportingRunner<'_, PB> {
    type E = Error;
    type PB = PB;
    type R = TraceContext<PB>;

    fn execute_config<T>(
        self,
        trace: T,
        config_trace: ConfigTrace,
        executed_until: &mut usize,
    ) -> Result<Self::R, Self::E>
    where
        T: AsRef<Trace<<Self::PB as ProtocolBehavior>::ProtocolTypes>>,
    {
        let trace = trace.as_ref();
        if config_trace.with_reseed {
            self.runner.registry.determinism_reseed_all_factories();
        }
        let mut ctx = TraceContext::new_config(self.runner.spawner.clone(), config_trace);
        let result = trace.execute(&mut ctx, &mut 0, config_trace.check_security_violation);
        *executed_until = ctx.executed_until;
        log::info!(
            "the trace ran to step {} of {}",
            ctx.executed_until,
            trace.steps.len()
        );
        for descriptor in trace.all_descriptors() {
            match ctx.find_agent(descriptor.name) {
                Ok(agent) => log::info!(
                    "final state of agent {}: {} ({}){}",
                    descriptor.name,
                    if agent.is_state_successful() {
                        "successful"
                    } else {
                        "not successful"
                    },
                    agent.describe_state(),
                    agent
                        .describe_outcome()
                        .map(|outcome| format!("; {outcome}"))
                        .unwrap_or_default()
                ),
                Err(_) => log::info!("final state of agent {}: not spawned", descriptor.name),
            }
        }
        result.map(|()| ctx)
    }
}

/// A [`Runner`] that prints, after each execution, the time spent in the PUTs and in the whole
/// execution (`crate::vendor_time`), on stdout: `vendor=<x>ms total=<y>ms <label>` (`execute
/// --time`). It prints where the execution runs, in the child of a [`ForkedRunner`] too, where the
/// per-thread count is. It runs the trace through a [`ReportingRunner`], so the final states are
/// logged as without `--time`.
#[derive(Debug)]
pub struct TimedRunner<'a, PB: ProtocolBehavior> {
    runner: &'a Runner<PB>,
    label: String,
}

impl<'a, PB: ProtocolBehavior> TimedRunner<'a, PB> {
    pub fn new(runner: &'a Runner<PB>, label: impl Into<String>) -> Self {
        Self {
            runner,
            label: label.into(),
        }
    }
}

impl<PB: ProtocolBehavior> Clone for TimedRunner<'_, PB> {
    fn clone(&self) -> Self {
        Self::new(self.runner, self.label.clone())
    }
}

impl<PB: ProtocolBehavior> TraceRunner for TimedRunner<'_, PB> {
    type E = Error;
    type PB = PB;
    type R = TraceContext<PB>;

    fn execute_config<T>(
        self,
        trace: T,
        config_trace: ConfigTrace,
        executed_until: &mut usize,
    ) -> Result<Self::R, Self::E>
    where
        T: AsRef<Trace<<Self::PB as ProtocolBehavior>::ProtocolTypes>>,
    {
        crate::vendor_time::reset();
        let start = Instant::now();
        let result =
            ReportingRunner::new(self.runner).execute_config(trace, config_trace, executed_until);
        let total = start.elapsed();
        let vendor = crate::vendor_time::read();
        let ms = |d: Duration| d.as_secs_f64() * 1000.0;
        println!(
            "vendor={:.3}ms total={:.3}ms {}",
            ms(vendor),
            ms(total),
            self.label
        );
        let _ = std::io::Write::flush(&mut std::io::stdout());
        result
    }
}

#[derive(Debug)]
pub struct ForkedRunner<T: TraceRunner> {
    runner: T,
    timeout: Option<Duration>,
}

impl<T: TraceRunner> ForkedRunner<T> {
    pub const fn new(runner: T) -> Self {
        Self {
            runner,
            timeout: None,
        }
    }

    pub fn with_timeout(mut self, timeout: impl Into<Option<Duration>>) -> Self {
        self.timeout = timeout.into();
        self
    }
}

impl<T> From<T> for ForkedRunner<T>
where
    T: TraceRunner,
{
    fn from(runner: T) -> Self {
        Self::new(runner)
    }
}

impl<T: TraceRunner + Clone> TraceRunner for &ForkedRunner<T> {
    type E = ForkError;
    type PB = T::PB;
    type R = ExecutionStatus;

    fn execute_config<Tr>(
        self,
        trace: Tr,
        config_trace: ConfigTrace,
        executed_until: &mut usize,
    ) -> Result<Self::R, Self::E>
    where
        Tr: AsRef<Trace<<Self::PB as ProtocolBehavior>::ProtocolTypes>>,
    {
        let runner = self.runner.clone();

        // armed in the parent, while it may still have a single thread: the child inherits it
        lsan::arm::<T::PB>();
        run_in_subprocess(
            || {
                // the leak oracle judges the memory of the execution, once its agents are dropped
                let leak_window = LeakWindow::open::<T::PB>();
                let ret = match runner.execute_config(trace, config_trace, executed_until) {
                    Ok(_) => 0,
                    Err(e) => {
                        log::info!("{}", e);
                        1
                    }
                };
                abort_on_leak(leak_window.close(), "the trace");

                std::process::exit(ret);
            },
            self.timeout,
        )
    }
}

/// Run traces on two different PUT to identify differences between the executions
#[derive(Debug, Clone)]
pub struct DifferentialRunner<PB: ProtocolBehavior> {
    registry: PutRegistry<PB>,
    first_spawner: Spawner<PB>,
    second_spawner: Spawner<PB>,
}

impl<PB: ProtocolBehavior> DifferentialRunner<PB> {
    pub fn new(
        registry: impl Into<PutRegistry<PB>>,
        first_spawner: impl Into<Spawner<PB>>,
        second_spawner: impl Into<Spawner<PB>>,
    ) -> Self {
        Self {
            registry: registry.into(),
            first_spawner: first_spawner.into(),
            second_spawner: second_spawner.into(),
        }
    }
}

impl<PB: ProtocolBehavior> TraceRunner for &DifferentialRunner<PB> {
    type E = Error;
    type PB = PB;
    type R = (TraceContext<Self::PB>, TraceContext<Self::PB>);

    /// Execute `trace` on the two PUTs provided by `self`, return `Ok` if both
    /// execution exhibit no differences, `Err(diff)` else
    fn execute_config<T>(
        self,
        trace: T,
        config_trace: ConfigTrace,
        executed_until: &mut usize,
    ) -> Result<Self::R, Self::E>
    where
        T: AsRef<Trace<<Self::PB as ProtocolBehavior>::ProtocolTypes>>,
    {
        if config_trace.with_reseed {
            // We reseed all PUTs before executing a trace!
            self.registry.determinism_reseed_all_factories();
        }

        log::debug!("Executing first PUT");
        let mut first_ctx = TraceContext::new(self.first_spawner.clone());
        let first_trace_status = trace.as_ref().execute(
            &mut first_ctx,
            &mut 0,
            config_trace.check_security_violation,
        );

        log::debug!("Executing second PUT");
        if config_trace.with_reseed {
            // The two PUTs can be one build, with one RNG: the second execution must not continue
            // the stream the first one used.
            self.registry.determinism_reseed_all_factories();
        }
        let mut second_ctx = TraceContext::new(self.second_spawner.clone());
        let second_trace_status = trace.as_ref().execute(
            &mut second_ctx,
            &mut 0,
            config_trace.check_security_violation,
        );

        // Check execution status first
        // Only match Error::Put and ignore Error::Term, Error::Fn, etc.
        let mut diff = vec![];
        #[cfg(not(feature = "ddyf-disable-status"))]
        match (&first_trace_status, &second_trace_status) {
            (Err(Error::Put(put1_error)), Err(Error::Put(put2_error))) => {
                // If both PUT fail at the same step we consider that they fail for the same
                // reason
                if first_ctx.executed_until != second_ctx.executed_until {
                    diff.push(
                        crate::differential::StatusDiff {
                            first_executed_steps: first_ctx.executed_until,
                            first_status: put1_error.to_string(),
                            second_executed_steps: second_ctx.executed_until,
                            second_status: put2_error.to_string(),
                            total_step: trace.as_ref().steps.len(),
                        }
                        .as_trace_difference(),
                    )
                }
            }
            (Err(Error::Put(put1_error)), second_put_status) => diff.push(
                crate::differential::StatusDiff {
                    first_executed_steps: first_ctx.executed_until,
                    first_status: put1_error.to_string(),
                    second_executed_steps: second_ctx.executed_until,
                    second_status: match second_put_status {
                        Ok(_) => "Success".into(),
                        Err(e) => e.to_string(),
                    },
                    total_step: trace.as_ref().steps.len(),
                }
                .as_trace_difference(),
            ),
            (first_put_status, Err(Error::Put(put2_error))) => diff.push(
                crate::differential::StatusDiff {
                    first_executed_steps: first_ctx.executed_until,
                    first_status: match first_put_status {
                        Ok(_) => "Success".into(),
                        Err(e) => e.to_string(),
                    },
                    second_executed_steps: second_ctx.executed_until,
                    second_status: put2_error.to_string(),
                    total_step: trace.as_ref().steps.len(),
                }
                .as_trace_difference(),
            ),
            _ => (),
        };

        // Maximum executed step on the two PUTs
        *executed_until = usize::max(first_ctx.executed_until, second_ctx.executed_until);

        //check if we have security claim violation (if security claims are enabled)
        diff.extend(match (&first_trace_status, &second_trace_status) {
            (Err(Error::SecurityClaim(put1_err)), Err(Error::SecurityClaim(put2_err))) => {
                vec![crate::differential::SecurityClaimDiff::BothError {
                    first_put: put1_err.to_string(),
                    second_put: put2_err.to_string(),
                }
                .as_trace_difference()]
            }
            (Err(Error::SecurityClaim(put1_err)), _) => {
                vec![crate::differential::SecurityClaimDiff::Different {
                    put: 1,
                    claim: put1_err.to_string(),
                }
                .as_trace_difference()]
            }
            (_, Err(Error::SecurityClaim(put2_err))) => {
                vec![crate::differential::SecurityClaimDiff::Different {
                    put: 2,
                    claim: put2_err.to_string(),
                }
                .as_trace_difference()]
            }
            _ => vec![],
        });

        // `diff` currently holds the status / security-claim differences. Run
        // them through the protocol's context-aware filter and see whether any
        // SURVIVES. This is the fail-closed short-circuit decision:
        //
        //   * a status/claim difference that survives filtering is itself the objective — keep the
        //     original short-circuit and do NOT also diff the (often incomparable,
        //     one-side-stopped-early) contexts;
        //   * if none survives — either there were none, OR every one was a documented-benign class
        //     the protocol shadows (e.g. sshpuffin's pre-auth banner strictness) — fall through and
        //     DO compare the knowledge/decryption contexts, so shadowing a status class can never
        //     suppress a genuine content divergence on the accepting side.
        //
        // TLS-safe: its filter never drops a Status/SecurityClaim, so a status
        // diff always survives -> else-branch -> knowledge not computed, exactly as
        // upstream. Only a protocol that opts a status class into its filter (i.e.
        // shadows it) reaches the knowledge comparison here.
        //
        // (Distinct from the compile-time `ddyf-disable-status` feature above,
        // which drops ALL status diffs wholesale for the "decrypt-only" build; this
        // runtime path drops only a specific, documented-benign CLASS.)
        let status_claim_diffs = diff;
        let kept_status_claim = <<PB as ProtocolBehavior>::ProtocolTypes as ProtocolTypes>::differential_fuzzing_filter_diffs(status_claim_diffs.clone());
        if kept_status_claim.is_empty() {
            // Compute the knowledge/decryption diffs and filter the FULL set with
            // the shadowed status/claim diffs still present as CONTEXT, so the
            // protocol can drop a benign status class TOGETHER with the
            // knowledge presence-difference it induces (e.g. banner reject on one
            // side => that side has no decrypted transcript => a `AlignedTranscript
            // vs ()` presence diff that is the SAME divergence, not a new one).
            let mut all = status_claim_diffs;
            all.extend(first_ctx.compare(&second_ctx, &trace.as_ref().descriptors));
            diff = <<PB as ProtocolBehavior>::ProtocolTypes as ProtocolTypes>::differential_fuzzing_filter_diffs(all);
        } else {
            diff = kept_status_claim;
        }

        if !diff.is_empty() {
            return Err(Error::Difference {
                differences: diff,
                put1_status: first_trace_status
                    .err()
                    .map_or("Success".into(), |x| x.to_string()),
                put2_status: second_trace_status
                    .err()
                    .map_or("Success".into(), |x| x.to_string()),
            });
        }

        Ok((first_ctx, second_ctx))
    }

    fn execute<T>(self, trace: T, executed_until: &mut usize) -> Result<Self::R, Self::E>
    where
        T: AsRef<Trace<<Self::PB as ProtocolBehavior>::ProtocolTypes>>,
    {
        self.execute_config(trace, ConfigTrace::default(), executed_until)
    }
}

#[derive(Debug, Clone)]
pub struct ForkError {
    reason: String,
}

impl ForkError {
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}

impl std::fmt::Display for ForkError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "forked trace execution error: {}", self.reason)
    }
}

impl From<Errno> for ForkError {
    fn from(e: Errno) -> Self {
        Self {
            reason: e.to_string(),
        }
    }
}

/// How a forked child ended, with the details [`ExecutionStatus`] leaves out.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum RawStatus {
    Exited(i32),
    /// Name of the signal (e.g. "SIGSEGV")
    Signaled(String),
    Timeout,
}

pub fn run_in_subprocess<R>(
    func: R,
    timeout: impl Into<Option<Duration>>,
) -> Result<ExecutionStatus, ForkError>
where
    R: FnOnce(),
{
    run_in_subprocess_wait(func, timeout).and_then(|status| match status {
        Waited::Status(status) => status.try_into(),
        Waited::Timeout => Ok(ExecutionStatus::Timeout),
    })
}

/// Run `func` in a forked child and return how the child ended.
pub fn run_in_subprocess_raw<R>(
    func: R,
    timeout: impl Into<Option<Duration>>,
) -> Result<RawStatus, ForkError>
where
    R: FnOnce(),
{
    match run_in_subprocess_wait(func, timeout)? {
        Waited::Timeout => Ok(RawStatus::Timeout),
        Waited::Status(Ok(Exited(_, code))) => Ok(RawStatus::Exited(code)),
        Waited::Status(Ok(Signaled(_, signal, _))) => {
            Ok(RawStatus::Signaled(signal.as_str().to_string()))
        }
        Waited::Status(status) => Err(ForkError {
            reason: format!("failed to retrieve process status: {status:?}"),
        }),
    }
}

enum Waited {
    Status(Result<WaitStatus, Errno>),
    Timeout,
}

fn run_in_subprocess_wait<R>(
    func: R,
    timeout: impl Into<Option<Duration>>,
) -> Result<Waited, ForkError>
where
    R: FnOnce(),
{
    fn do_fork<R>(f: R) -> Result<Pid, ForkError>
    where
        R: FnOnce(),
    {
        match unsafe { fork() }? {
            ForkResult::Parent { child, .. } => Ok(child),
            ForkResult::Child => {
                f();
                std::process::exit(0);
            }
        }
    }

    fn collect_child(child_pid: impl Into<Pid>) -> Result<WaitStatus, ForkError> {
        let pid = child_pid.into();
        match waitpid(pid, Some(WaitPidFlag::WNOHANG)) {
            Ok(status @ (Exited(..) | Signaled(..))) => Ok(status),
            other => {
                // NOTE Child process has not terminated yet. We kill it.
                if let Err(errno @ (Errno::EINVAL | Errno::EPERM)) = kill(pid, Signal::SIGKILL) {
                    log::error!("kill({pid}, SIGKILL) failed: {errno}");
                    return Err(ForkError {
                        reason: format!("failed to retrieve process status: {other:?}"),
                    });
                }

                waitpid(pid, Some(WaitPidFlag::empty())).map_err(ForkError::from)
            }
        }
    }

    // the handlers first: a child that ends at once must not have its SIGCHLD delivered before
    // anyone listens (the wait would last until the timeout, or for ever without one)
    let mut signals = signal_hook::iterator::SignalsInfo::<
        signal_hook::iterator::exfiltrator::WithOrigin,
    >::new([signal_hook::consts::SIGUSR1, signal_hook::consts::SIGCHLD])
    .map_err(|e| ForkError {
        reason: format!("failed to register signal handlers: {e}"),
    })?;

    let executor_pid = do_fork(func)?;

    let mut watchdog = WatchDog::new();
    watchdog.start(timeout.into());

    let mut result = Waited::Timeout;
    for info in &mut signals {
        let source = info.process.map(|p| p.pid);
        result = match info.signal {
            // the timeout of this execution's watchdog: a SIGUSR1 of an earlier execution's
            // watchdog, delivered late, is not
            signal_hook::consts::SIGUSR1
                if source == Some(std::process::id() as i32) && watchdog.fired() =>
            {
                collect_child(executor_pid).ok();
                Waited::Timeout
            }
            signal_hook::consts::SIGCHLD if source == Some(executor_pid.as_raw()) => {
                Waited::Status(Ok(collect_child(executor_pid)?))
            }
            _ => {
                continue;
            }
        };
        break;
    }

    Ok(result)
}

struct WatchDog {
    channel: Option<mpsc::Sender<()>>,
    /// Set when this watchdog's timeout expires, before its first SIGUSR1
    fired: Arc<AtomicBool>,
    /// The thread of the watchdog, joined when it is dropped
    thread: Option<std::thread::JoinHandle<()>>,
}

impl WatchDog {
    pub fn new() -> Self {
        Self {
            channel: None,
            fired: Arc::new(AtomicBool::new(false)),
            thread: None,
        }
    }

    /// Whether this watchdog's timeout expired.
    pub fn fired(&self) -> bool {
        self.fired.load(Ordering::SeqCst)
    }

    pub fn start(&mut self, timeout: Option<Duration>) {
        let duration = if let Some(duration) = timeout {
            duration
        } else {
            return;
        };

        let (send, recv) = mpsc::channel::<()>();
        self.channel = Some(send);
        let fired = self.fired.clone();

        self.thread = Some(std::thread::spawn(move || {
            // NOTE wait on the channel, not with a sleep: when the execution ends first, the
            // watchdog is dropped with its sender and the thread leaves without
            // signaling. A sleeping watchdog sent its SIGUSR1 anyway, which the next
            // execution of the process took for its own timeout.
            if let Err(mpsc::RecvTimeoutError::Disconnected) | Ok(()) = recv.recv_timeout(duration)
            {
                return;
            }
            fired.store(true, Ordering::SeqCst);
            // signal the execution, again every 200 ms until it ends (its wait drops the watchdog)
            loop {
                // a signal to this process cannot fail; if it ever did, the thread stops (no panic)
                if let Err(e) = kill(nix::unistd::Pid::this(), Signal::SIGUSR1) {
                    log::error!("watchdog: cannot signal the timeout: {e}");
                    break;
                }
                match recv.recv_timeout(Duration::from_millis(200)) {
                    Err(mpsc::RecvTimeoutError::Timeout) => continue,
                    Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
        }));
    }
}

impl Drop for WatchDog {
    fn drop(&mut self) {
        // Close the channel: the thread leaves at once (Disconnected). Then wait for it, so that
        // the next fork() never happens while this thread is still exiting. Under ASan (LLVM 14)
        // the allocator is not fork-safe: a child forked at that moment can inherit one of its
        // locks and hang until its timeout.
        self.channel.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ExecutionStatus {
    Timeout,
    Crashed,
    Success,
    Interrupted,
    Failure(i32),
}

impl TryFrom<Result<WaitStatus, Errno>> for ExecutionStatus {
    type Error = ForkError;

    fn try_from(status: Result<WaitStatus, Errno>) -> Result<Self, Self::Error> {
        match status {
            Ok(Signaled(_, Signal::SIGSEGV | Signal::SIGABRT, _)) => Ok(Self::Crashed),
            Ok(Signaled(_, _, _)) => Ok(Self::Interrupted),
            Ok(Exited(_, code)) => match code {
                0 => Ok(Self::Success),
                _ => Ok(Self::Failure(code)),
            },
            Ok(s) => Err(ForkError {
                reason: format!("failed to retrieve process status: {s:?}"),
            }),
            Err(e) => Err(ForkError {
                reason: format!("failed to retrieve process status: {e:?}"),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forked_children_report_exit_codes_signals_and_timeouts() {
        assert_eq!(
            run_in_subprocess_raw(|| std::process::exit(10), None).unwrap(),
            RawStatus::Exited(10)
        );
        assert_eq!(
            run_in_subprocess_raw(|| std::process::abort(), None).unwrap(),
            RawStatus::Signaled("SIGABRT".into())
        );
        assert_eq!(
            run_in_subprocess_raw(
                || std::thread::sleep(Duration::from_secs(20)),
                Duration::from_millis(200)
            )
            .unwrap(),
            RawStatus::Timeout
        );
        // a finished execution's watchdog does not time out the next one
        assert_eq!(
            run_in_subprocess_raw(|| std::process::exit(0), Duration::from_millis(300)).unwrap(),
            RawStatus::Exited(0)
        );
        assert_eq!(
            run_in_subprocess_raw(
                || std::thread::sleep(Duration::from_millis(800)),
                Duration::from_secs(5)
            )
            .unwrap(),
            RawStatus::Exited(0)
        );

        // a SIGUSR1 that is not this execution's watchdog's (one of an earlier execution, delivered
        // late) does not time it out
        let stale = std::thread::spawn(|| {
            std::thread::sleep(Duration::from_millis(200));
            kill(Pid::this(), Signal::SIGUSR1).unwrap();
        });
        assert_eq!(
            run_in_subprocess_raw(
                || std::thread::sleep(Duration::from_millis(800)),
                Duration::from_secs(5)
            )
            .unwrap(),
            RawStatus::Exited(0)
        );
        stale.join().unwrap();

        // children that end at once, many times: each SIGCHLD is heard (the handlers are registered
        // before the fork), no wait lasts until its timeout
        let start = std::time::Instant::now();
        for _ in 0..50 {
            assert_eq!(
                run_in_subprocess_raw(|| std::process::exit(3), Duration::from_secs(5)).unwrap(),
                RawStatus::Exited(3)
            );
        }
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "{:?}",
            start.elapsed()
        );

        // the statuses of the existing runner are unchanged
        assert_eq!(
            run_in_subprocess(|| std::process::exit(1), None).unwrap(),
            ExecutionStatus::Failure(1)
        );
        assert_eq!(
            run_in_subprocess(|| std::process::abort(), None).unwrap(),
            ExecutionStatus::Crashed
        );
    }
}
