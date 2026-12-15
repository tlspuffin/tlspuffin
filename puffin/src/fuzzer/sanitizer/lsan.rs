//! The leak oracle: LeakSanitizer after each trace, on the memory the trace allocated.
//!
//! LeakSanitizer (LSan, part of the ASan runtime) reports the heap blocks no pointer reaches any
//! more. By default it checks once, when the process exits: too late for a fuzzer, whose client
//! runs thousands of traces and never exits normally. Its recoverable check
//! (`__lsan_do_recoverable_leak_check`) can run at any time, but it judges the whole process and
//! reports a lost block again at every later check. A verdict on one trace therefore needs the
//! memory of everything else kept out of the check:
//!
//! - **Arming** ([`arm`]), once per process, while it has a single thread (at the start of
//!   [`crate::cli::main`]): a first check finds no block already lost, else the oracle stays off in
//!   this process; the arming thread becomes the trace thread and is LSan-disabled
//!   (`__lsan_disable`): what it allocates between traces is ignored; allocation hooks are
//!   installed: whatever other threads allocate is ignored (`__lsan_ignore_object`).
//! - **Windows** ([`LeakWindow`]): around one execution of a trace, from before its agents are
//!   spawned to after they are dropped. In a window, the trace thread is enabled and the hooks
//!   track the blocks it allocates and frees. At the end, LSan checks only if the trace kept more
//!   of its blocks than it freed of those earlier traces kept (the state of the libraries, which
//!   the hooks remember until it is freed; the fuzzer's own blocks do not count): a check costs
//!   about ten executions, and most traces free all their memory, or replace blocks earlier traces
//!   kept (the oldest entry of an error queue, a state reseeded at each trace). A block that a
//!   library keeps in a cache is still reached and is no leak. A leak is missed only if its trace
//!   also frees more blocks of earlier traces than it keeps.
//! - **Fork**: a child inherits the state. Memory that only another thread of the parent reached
//!   would look lost in the child, but every block of the other threads is ignored since the
//!   arming, which happened while the process had one thread.
//!
//! A leak is an objective of the fuzzer: [`abort_on_leak`] aborts after LSan's report, as ASan does
//! after its own (`abort_on_error`), and the input is recorded as a crash. The process cannot go
//! on: the lost memory would be reported again after every later trace.
//!
//! The oracle needs the ASan runtime (a PUT built with the `asan` modifier is in the binary), with
//! `detect_leaks=1` and `malloc_context_size` at least 2 (LeakSanitizer drops the leaks whose
//! allocation has no caller: the default options of puffin, [`super::asan::DEFAULT_OPTIONS`], are
//! both), and a protocol that asks for it ([`crate::protocol::ProtocolBehavior::LEAK_ORACLE`]).
//! `detect_leaks=0` turns it off.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use crate::protocol::ProtocolBehavior;

/// Whether the leak oracle judges the traces of this process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OracleState {
    /// LeakSanitizer is not there or not on: no ASan runtime, `detect_leaks=0`, an OS without LSan
    Unavailable(String),
    /// LeakSanitizer is on, but no leak could be blamed on a trace (memory lost before the first
    /// trace, a process with several threads when it was armed)
    Disabled(String),
    /// Each execution of a trace is checked
    Armed,
}

impl fmt::Display for OracleState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OracleState::Unavailable(why) => write!(f, "unavailable ({why})"),
            OracleState::Disabled(why) => write!(f, "disabled ({why})"),
            OracleState::Armed => write!(f, "armed: a leak of a trace is an objective"),
        }
    }
}

/// The verdict of a [`LeakWindow`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The oracle does not judge this execution (see [`OracleState`])
    NotJudged,
    /// The trace kept no more of its blocks than it freed of those earlier traces kept: no check
    /// was needed. It freed all its blocks, or replaced blocks of earlier traces (the oldest entry
    /// of an error queue, a state reseeded at each trace)
    NotGrown,
    /// Some blocks of the trace were still allocated, and LSan found them all reachable (a cache
    /// of the library, for instance)
    NoLeak,
    /// LSan found blocks of the trace that nothing reaches: it printed its report
    Leaked,
}

/// Counts of the windows of this process (for measurement and the logs).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// Windows that judged an execution
    pub windows: u64,
    /// Of these, those that needed a check of LSan
    pub checks: u64,
    /// Of these, those whose check found a leak
    pub leaks: u64,
}

/// The oracle logs its [`stats`] every this many windows (at info level).
const SUMMARY_EVERY: u64 = 10_000;

/// [`stats`] of this process.
static WINDOWS: AtomicU64 = AtomicU64::new(0);
static CHECKS: AtomicU64 = AtomicU64::new(0);
static LEAKS: AtomicU64 = AtomicU64::new(0);

/// The counts of the windows of this process so far.
pub fn stats() -> Stats {
    Stats {
        windows: WINDOWS.load(Ordering::Relaxed),
        checks: CHECKS.load(Ordering::Relaxed),
        leaks: LEAKS.load(Ordering::Relaxed),
    }
}

/// The state of the oracle in this process: [`arm`] sets it once.
static STATE: OnceLock<OracleState> = OnceLock::new();

/// Arms the leak oracle for the traces of `PB` and returns its state; `None` if the protocol does
/// not ask for it ([`ProtocolBehavior::LEAK_ORACLE`]): its traces are never judged and the process
/// is left as it is. The first call decides for the whole process (and its forked children): arm
/// before any thread is started, as [`crate::cli::main`] does.
pub fn arm<PB: ProtocolBehavior>() -> Option<&'static OracleState> {
    PB::LEAK_ORACLE.then(|| STATE.get_or_init(imp::arm))
}

/// The state of the oracle, `None` if it was never armed.
pub fn state() -> Option<&'static OracleState> {
    STATE.get()
}

/// A window around one execution of a trace: open it before the agents are spawned, close it after
/// they are dropped ([`LeakWindow::close`]). Dropped without [`LeakWindow::close`] (a panic), it
/// judges nothing.
#[must_use = "close the window to have its verdict"]
pub struct LeakWindow {
    open: bool,
    /// A window that judges its execution; else it only observes it ([`LeakWindow::observe`])
    judge: bool,
}

impl LeakWindow {
    /// Opens a window for an execution of a trace of `PB`. It judges nothing unless the protocol
    /// asks for the oracle, the oracle is armed, and this is the trace thread (the one that
    /// armed it).
    pub fn open<PB: ProtocolBehavior>() -> Self {
        let open = arm::<PB>() == Some(&OracleState::Armed) && imp::open(true);
        LeakWindow { open, judge: true }
    }

    /// Opens a window that judges nothing (LeakSanitizer stays off for it) but remembers the
    /// blocks the execution keeps: the state of the libraries, which a later trace may replace
    /// without a check. For the executions outside the fuzzer's harness (the introspection stage,
    /// the bit-level mutations that run a trace): the state they leave would otherwise make the
    /// next judged trace that replaces it need a check. Closes when dropped.
    pub fn observe<PB: ProtocolBehavior>() -> Self {
        let open = arm::<PB>() == Some(&OracleState::Armed) && imp::open(false);
        LeakWindow { open, judge: false }
    }

    /// Closes the window and checks for leaks if the trace kept more of its blocks than it freed
    /// of those earlier traces kept.
    pub fn close(mut self) -> Verdict {
        if !self.open {
            return Verdict::NotJudged;
        }
        self.open = false;
        if !self.judge {
            imp::close(false, false);
            return Verdict::NotJudged;
        }
        let verdict = imp::close(true, true);
        let windows = WINDOWS.fetch_add(1, Ordering::Relaxed) + 1;
        if verdict != Verdict::NotGrown {
            CHECKS.fetch_add(1, Ordering::Relaxed);
        }
        if verdict == Verdict::Leaked {
            LEAKS.fetch_add(1, Ordering::Relaxed);
        }
        if windows % SUMMARY_EVERY == 0 {
            let stats = stats();
            log::info!(
                "leak oracle: {} traces judged, {} checked by LeakSanitizer, {} leaks",
                stats.windows,
                stats.checks,
                stats.leaks
            );
        }
        verdict
    }
}

impl Drop for LeakWindow {
    fn drop(&mut self) {
        if self.open {
            imp::close(self.judge, false);
        }
    }
}

/// Ends the process if `verdict` is a leak, the way ASan does after a report (`abort_on_error`):
/// LibAFL records the input as a crash, `execute --outcome` as a crash whose ASan report is a
/// `memory-leak`. `what` names the execution in the log.
pub fn abort_on_leak(verdict: Verdict, what: &str) {
    if verdict == Verdict::Leaked {
        log::error!(
            "LeakSanitizer: {what} leaked memory (its report is above); aborting, as after an ASan \
             report"
        );
        std::process::abort();
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use std::cell::{Cell, UnsafeCell};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use super::{OracleState, Verdict};
    use crate::fuzzer::sanitizer::asan;

    type CheckFn = unsafe extern "C" fn() -> libc::c_int;
    type ToggleFn = unsafe extern "C" fn();
    type IgnoreFn = unsafe extern "C" fn(*const libc::c_void);
    type MallocHook = unsafe extern "C" fn(*const libc::c_void, libc::size_t);
    type FreeHook = unsafe extern "C" fn(*const libc::c_void);
    type InstallHooksFn = unsafe extern "C" fn(Option<MallocHook>, Option<FreeHook>) -> libc::c_int;
    type AllocStackFn = unsafe extern "C" fn(
        *mut libc::c_void,
        *mut *mut libc::c_void,
        libc::size_t,
        *mut libc::c_int,
    ) -> libc::size_t;
    type SymbolizeFn = unsafe extern "C" fn(
        *mut libc::c_void,
        *const libc::c_char,
        *mut libc::c_char,
        libc::size_t,
    );

    /// The functions of the LSan runtime, found by `dlsym`: puffin links without them.
    struct Runtime {
        check: CheckFn,
        disable: ToggleFn,
        enable: ToggleFn,
    }

    static RUNTIME: std::sync::OnceLock<Runtime> = std::sync::OnceLock::new();

    /// `__lsan_ignore_object`, for the hooks (a plain load: no lock in a hook).
    static IGNORE_OBJECT: AtomicUsize = AtomicUsize::new(0);

    /// Set once the oracle is armed: the hooks do nothing before (or ever, if it is not).
    static HOOKS_ACTIVE: AtomicBool = AtomicBool::new(false);

    /// The role of a thread for the hooks. A `const` thread local without destructor: reading it
    /// allocates nothing, which a malloc hook requires.
    const OTHER: u8 = 0;
    const TRACE_IDLE: u8 = 1;
    const TRACE_WINDOW: u8 = 2;
    thread_local! {
        static ROLE: Cell<u8> = const { Cell::new(OTHER) };
    }

    fn symbol<T: Copy>(name: &std::ffi::CStr) -> Option<T> {
        // SAFETY: dlsym with RTLD_DEFAULT and a NUL-terminated name only looks the symbol up; the
        // caller gives the function type of the runtime's declaration
        // (compiler-rt/include/sanitizer/{lsan_interface,allocator_interface}.h).
        unsafe {
            let address = libc::dlsym(libc::RTLD_DEFAULT, name.as_ptr());
            if address.is_null() {
                None
            } else {
                Some(std::mem::transmute_copy::<*mut libc::c_void, T>(&address))
            }
        }
    }

    /// The number of threads of this process (`None` if /proc cannot tell).
    fn thread_count() -> Option<usize> {
        std::fs::read_dir("/proc/self/task")
            .ok()
            .map(|tasks| tasks.count())
    }

    pub(super) fn arm() -> OracleState {
        if !asan::asan_runtime_linked() {
            return OracleState::Unavailable("no ASan runtime in this binary".into());
        }
        match asan::runtime_flag("detect_leaks", asan::DETECT_LEAKS_DEFAULT) {
            Some(true) => {}
            Some(false) => return OracleState::Unavailable("detect_leaks=0".into()),
            None => {
                return OracleState::Unavailable(
                    "detect_leaks is unknown (an ASan option file that cannot be read)".into(),
                )
            }
        }
        match asan::runtime_int_flag("malloc_context_size", asan::MALLOC_CONTEXT_SIZE_DEFAULT) {
            Some(size) if size >= asan::LEAK_MALLOC_CONTEXT_SIZE => {}
            Some(size) => {
                return OracleState::Unavailable(format!(
                    "malloc_context_size={size}: LeakSanitizer drops the leaks whose allocation \
                     stack has no caller, it needs at least {}",
                    asan::LEAK_MALLOC_CONTEXT_SIZE
                ))
            }
            None => return OracleState::Unavailable("malloc_context_size is unknown".into()),
        }
        let (Some(check), Some(disable), Some(enable), Some(ignore), Some(install)) = (
            symbol::<CheckFn>(c"__lsan_do_recoverable_leak_check"),
            symbol::<ToggleFn>(c"__lsan_disable"),
            symbol::<ToggleFn>(c"__lsan_enable"),
            symbol::<IgnoreFn>(c"__lsan_ignore_object"),
            symbol::<InstallHooksFn>(c"__sanitizer_install_malloc_and_free_hooks"),
        ) else {
            return OracleState::Unavailable("the ASan runtime has no LSan interface".into());
        };
        match thread_count() {
            Some(1) => {}
            Some(threads) => {
                return OracleState::Disabled(format!(
                    "the process had {threads} threads when the oracle was armed: their memory \
                     would look lost in a forked child"
                ))
            }
            None => return OracleState::Disabled("/proc/self/task cannot be read".into()),
        }
        // SAFETY: functions of the ASan runtime, with their declared signatures; the hooks
        // allocate nothing and take no lock of their own.
        unsafe {
            if install(Some(malloc_hook), Some(free_hook)) == 0 {
                return OracleState::Disabled(
                    "the ASan runtime has no room for more allocation hooks".into(),
                );
            }
            // the first check: memory already lost could only be blamed on a trace
            scrub_stack();
            if check() != 0 {
                return OracleState::Disabled(
                    "memory was lost before the first trace (see LeakSanitizer's report above)"
                        .into(),
                );
            }
            IGNORE_OBJECT.store(ignore as usize, Ordering::Relaxed);
            ROLE.set(TRACE_IDLE);
            disable();
        }
        let _ = RUNTIME.set(Runtime {
            check,
            disable,
            enable,
        });
        HOOKS_ACTIVE.store(true, Ordering::Release);
        OracleState::Armed
    }

    /// Starts tracking the trace thread's blocks, LeakSanitizer enabled if `enable` (a judging
    /// window); `false` on another thread or in a window (nothing is tracked).
    pub(super) fn open(enable: bool) -> bool {
        if ROLE.get() != TRACE_IDLE {
            return false;
        }
        let Some(runtime) = RUNTIME.get() else {
            return false;
        };
        // SAFETY: only the trace thread, outside a window, gets here: no hook uses the set
        unsafe { LIVE.reset() };
        if enable {
            // SAFETY: balanced with the `disable` of the arming or of the last `close`
            unsafe { (runtime.enable)() };
        }
        ROLE.set(TRACE_WINDOW);
        true
    }

    /// Stops tracking, remembers the blocks the trace kept, and, if `judge` and the trace kept more
    /// of its blocks than it freed of those earlier traces kept, runs LSan's check.
    pub(super) fn close(enabled: bool, judge: bool) -> Verdict {
        let runtime = RUNTIME.get().expect("a window is open only once armed");
        ROLE.set(TRACE_IDLE);
        if enabled {
            // SAFETY: balanced with the `enable` of `open`
            unsafe { (runtime.disable)() };
        }
        // SAFETY: the trace thread is no longer in a window: no hook uses the set
        let (live, old_freed, overflowed) =
            unsafe { (LIVE.live(), LIVE.old_freed(), LIVE.overflowed()) };
        // the blocks the execution kept: the state of the libraries, which a later trace may
        // replace
        // SAFETY: the window is closed: no hook uses the tables
        unsafe { LIVE.for_each_live(|block| KEPT.insert(block)) };
        if !judge {
            return Verdict::NotJudged;
        }
        // A trace whose blocks still allocated are no more than the blocks of earlier traces it
        // freed has not grown the libraries' state: it freed all its memory, or replaced the
        // blocks earlier traces kept with new ones, as a library does at each connection (the
        // oldest entry of an error queue, BoringSSL's RNG state reseeded): no check, which costs
        // tenfold the execution in a fuzzer. Only such blocks count, not the fuzzer's own (a trace
        // freed in the window): a leak adds a block to the replacements and is checked; it is
        // missed only if the trace also frees more blocks of earlier traces than it keeps (a cache
        // it empties).
        log::trace!(
            "leak oracle: the trace kept {live} of its blocks, replaced {old_freed} that earlier \
             traces kept"
        );
        if live <= old_freed && !overflowed {
            return Verdict::NotGrown;
        }
        log::debug!(
            "leak oracle: {}{live} blocks of the trace still allocated, {old_freed} of earlier \
             traces replaced: LeakSanitizer checks",
            if overflowed {
                "too many blocks to track, "
            } else {
                ""
            }
        );
        log_survivors(3);
        scrub_stack();
        // SAFETY: the runtime's function, with its declared signature
        if unsafe { (runtime.check)() } != 0 {
            Verdict::Leaked
        } else {
            Verdict::NoLeak
        }
    }

    /// Zeroes the stack below the caller. LeakSanitizer scans the stack of the checking thread from
    /// its stack pointer up, as roots: a pointer to a lost block left in a slot of a returned frame
    /// (of the trace, or of the code that lost it) would make it look reached.
    #[inline(never)]
    fn scrub_stack() {
        let mut zeros = [0u8; 32 * 1024];
        std::hint::black_box(&mut zeros);
    }

    /// Logs where the first `limit` blocks of the trace still allocated come from (debug level):
    /// what makes a window need a check of LeakSanitizer. The stack is as deep as
    /// `malloc_context_size` allows (2 by default: the allocator's caller).
    fn log_survivors(limit: usize) {
        if !log::log_enabled!(log::Level::Debug) {
            return;
        }
        let (Some(alloc_stack), Some(symbolize)) = (
            symbol::<AllocStackFn>(c"__asan_get_alloc_stack"),
            symbol::<SymbolizeFn>(c"__sanitizer_symbolize_pc"),
        ) else {
            return;
        };
        // SAFETY: the window is closed: no hook uses the set
        for block in unsafe { LIVE.pointers(limit) } {
            let mut trace = [std::ptr::null_mut(); 16];
            let mut thread = 0;
            // SAFETY: the runtime's functions, with their declared signatures, on a block ASan
            // allocated and that is still allocated; the buffers are as long as given
            let frames = unsafe {
                let depth = alloc_stack(
                    block as *mut libc::c_void,
                    trace.as_mut_ptr(),
                    trace.len(),
                    &mut thread,
                );
                trace[..depth.min(trace.len())]
                    .iter()
                    .skip(1) // the allocator
                    .map(|pc| {
                        let mut name = [0 as libc::c_char; 256];
                        symbolize(*pc, c"%f".as_ptr(), name.as_mut_ptr(), name.len());
                        std::ffi::CStr::from_ptr(name.as_ptr())
                            .to_string_lossy()
                            .into_owned()
                    })
                    .collect::<Vec<_>>()
            };
            log::debug!(
                "leak oracle: block {block:#x} of the trace still allocated, from {}",
                frames.join(" < ")
            );
        }
    }

    unsafe extern "C" fn malloc_hook(ptr: *const libc::c_void, _size: libc::size_t) {
        if !HOOKS_ACTIVE.load(Ordering::Acquire) {
            return;
        }
        match ROLE.get() {
            // SAFETY: only the trace thread is in a window
            TRACE_WINDOW => unsafe { LIVE.insert(ptr as usize) },
            // already ignored: allocated while LSan is disabled on this thread
            TRACE_IDLE => {}
            _ => {
                let ignore = IGNORE_OBJECT.load(Ordering::Relaxed);
                if ignore != 0 {
                    // SAFETY: `__lsan_ignore_object`, stored at the arming; ASan calls the hook
                    // once the block is allocated (asan_allocator.cpp,
                    // `Allocate`), so it can tag it
                    unsafe { std::mem::transmute::<usize, IgnoreFn>(ignore)(ptr) };
                }
            }
        }
    }

    unsafe extern "C" fn free_hook(ptr: *const libc::c_void) {
        if !HOOKS_ACTIVE.load(Ordering::Acquire) || ptr.is_null() {
            return;
        }
        // SAFETY: only the trace thread uses the tables (the role is a thread local)
        unsafe {
            match ROLE.get() {
                // a block of this window, or one an earlier window kept: a replacement
                TRACE_WINDOW => {
                    if !LIVE.remove(ptr as usize) && KEPT.remove(ptr as usize) {
                        LIVE.count_replaced();
                    }
                }
                // freed between two traces: no longer one a later trace may replace
                TRACE_IDLE => {
                    KEPT.remove(ptr as usize);
                }
                _ => {}
            }
        }
    }

    /// The blocks the trace thread allocated in the current window and did not free: an open
    /// addressing table of fixed size, which allocates nothing. Each slot holds a pointer tagged
    /// with the generation of its window (pointers fit in 48 bits), so that a new window empties
    /// the table by changing the generation.
    struct LiveSet {
        slots: UnsafeCell<[u64; LIVE_SLOTS]>,
        generation: Cell<u64>,
        used: Cell<usize>,
        live: Cell<usize>,
        /// Blocks an earlier window kept ([`KEPT`]) and this one freed
        old_freed: Cell<usize>,
        overflowed: Cell<bool>,
    }

    const LIVE_BITS: u32 = 16;
    const LIVE_SLOTS: usize = 1 << LIVE_BITS;
    /// Slots in use (blocks and tombstones) past which the table counts as overflowed: the window
    /// then always ends with a check
    const LIVE_MAX_USED: usize = LIVE_SLOTS / 2;
    const POINTER_MASK: u64 = (1 << 48) - 1;
    /// The pointer of a removed block's slot
    const TOMBSTONE: u64 = 1;

    // SAFETY: only the trace thread uses the set, in a window (see the callers)
    unsafe impl Sync for LiveSet {}

    static LIVE: LiveSet = LiveSet {
        slots: UnsafeCell::new([0; LIVE_SLOTS]),
        generation: Cell::new(1),
        used: Cell::new(0),
        live: Cell::new(0),
        old_freed: Cell::new(0),
        overflowed: Cell::new(false),
    };

    impl LiveSet {
        fn start(pointer: u64) -> usize {
            // Fibonacci hashing of the pointer without its alignment bits
            ((pointer >> 4).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> (64 - LIVE_BITS)) as usize
        }

        unsafe fn reset(&self) {
            let mut generation = self.generation.get() + 1;
            if generation == 1 << 16 {
                // the tags would repeat: empty the slots for real
                unsafe { (*self.slots.get()).fill(0) };
                generation = 1;
            }
            self.generation.set(generation);
            self.used.set(0);
            self.live.set(0);
            self.old_freed.set(0);
            self.overflowed.set(false);
        }

        unsafe fn insert(&self, pointer: usize) {
            let pointer = pointer as u64;
            if self.overflowed.get() {
                return;
            }
            if self.used.get() >= LIVE_MAX_USED || pointer > POINTER_MASK || pointer <= TOMBSTONE {
                self.overflowed.set(true);
                return;
            }
            let generation = self.generation.get();
            let slots = unsafe { &mut *self.slots.get() };
            let mut i = Self::start(pointer);
            // a free slot exists: at most half of them are used
            while slots[i] >> 48 == generation {
                i = (i + 1) % LIVE_SLOTS;
            }
            slots[i] = generation << 48 | pointer;
            self.used.set(self.used.get() + 1);
            self.live.set(self.live.get() + 1);
        }

        /// Removes a block of this window; `false` if it is not one (allocated before the window,
        /// or by another thread). Overflowed, the table cannot tell and says `true`.
        unsafe fn remove(&self, pointer: usize) -> bool {
            let pointer = pointer as u64;
            if self.overflowed.get() {
                return true;
            }
            let generation = self.generation.get();
            let slots = unsafe { &mut *self.slots.get() };
            let mut i = Self::start(pointer);
            while slots[i] >> 48 == generation {
                if slots[i] & POINTER_MASK == pointer {
                    slots[i] = generation << 48 | TOMBSTONE;
                    self.live.set(self.live.get() - 1);
                    return true;
                }
                i = (i + 1) % LIVE_SLOTS;
            }
            false
        }

        /// Counts a block an earlier window kept and this one freed (a replacement).
        unsafe fn count_replaced(&self) {
            self.old_freed.set(self.old_freed.get() + 1);
        }

        /// Calls `f` with each block of the current window still allocated.
        unsafe fn for_each_live(&self, mut f: impl FnMut(usize)) {
            let generation = self.generation.get();
            let slots = unsafe { &*self.slots.get() };
            for slot in slots.iter() {
                if *slot >> 48 == generation && *slot & POINTER_MASK != TOMBSTONE {
                    f((slot & POINTER_MASK) as usize);
                }
            }
        }

        unsafe fn live(&self) -> usize {
            self.live.get()
        }

        unsafe fn old_freed(&self) -> usize {
            self.old_freed.get()
        }

        /// The first `limit` blocks of the current window still allocated.
        unsafe fn pointers(&self, limit: usize) -> Vec<usize> {
            let generation = self.generation.get();
            let slots = unsafe { &*self.slots.get() };
            slots
                .iter()
                .filter(|slot| *slot >> 48 == generation && *slot & POINTER_MASK != TOMBSTONE)
                .map(|slot| (slot & POINTER_MASK) as usize)
                .take(limit)
                .collect()
        }

        unsafe fn overflowed(&self) -> bool {
            self.overflowed.get()
        }
    }

    /// The blocks that windows kept (still allocated when they closed), until they are freed: the
    /// state of the libraries that the next traces may replace. A persistent open addressing table
    /// of fixed size, which allocates nothing. Its entries are the pointers with their high bits
    /// set ([`KEPT_TAG`]): LeakSanitizer scans the globals for pointers, and an entry must not make
    /// a block look reached. Full (more than half of its slots kept after a compaction), it stops
    /// recording: a block it does not know is not counted as replaced, and a window checks more.
    struct KeptSet {
        slots: UnsafeCell<[u64; KEPT_SLOTS]>,
        /// The kept blocks of a compaction, in order
        spare: UnsafeCell<[u64; KEPT_SLOTS]>,
        used: Cell<usize>,
        kept: Cell<usize>,
        full: Cell<bool>,
    }

    const KEPT_BITS: u32 = 17;
    const KEPT_SLOTS: usize = 1 << KEPT_BITS;
    /// Slots in use (blocks and tombstones) past which the table is compacted
    const KEPT_MAX_USED: usize = KEPT_SLOTS * 3 / 4;
    /// Not an address: the high bits of an entry
    const KEPT_TAG: u64 = 0xA5A5 << 48;

    // SAFETY: only the trace thread uses the set (see the callers)
    unsafe impl Sync for KeptSet {}

    static KEPT: KeptSet = KeptSet {
        slots: UnsafeCell::new([0; KEPT_SLOTS]),
        spare: UnsafeCell::new([0; KEPT_SLOTS]),
        used: Cell::new(0),
        kept: Cell::new(0),
        full: Cell::new(false),
    };

    impl KeptSet {
        fn start(pointer: u64) -> usize {
            ((pointer >> 4).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> (64 - KEPT_BITS)) as usize
        }

        /// Records a block a window kept (outside the hooks: it may compact the table).
        unsafe fn insert(&self, pointer: usize) {
            let pointer = pointer as u64;
            if self.full.get() || pointer > POINTER_MASK || pointer <= TOMBSTONE {
                return;
            }
            if self.used.get() >= KEPT_MAX_USED {
                unsafe { self.compact() };
                if self.full.get() {
                    return;
                }
            }
            let entry = pointer | KEPT_TAG;
            let slots = unsafe { &mut *self.slots.get() };
            let mut i = Self::start(pointer);
            // a free slot exists: at most three quarters of them are used
            while slots[i] != 0 {
                if slots[i] == entry {
                    return;
                }
                i = (i + 1) % KEPT_SLOTS;
            }
            slots[i] = entry;
            self.used.set(self.used.get() + 1);
            self.kept.set(self.kept.get() + 1);
        }

        /// Forgets a freed block; whether it was kept.
        unsafe fn remove(&self, pointer: usize) -> bool {
            if self.kept.get() == 0 {
                return false;
            }
            let entry = pointer as u64 | KEPT_TAG;
            let slots = unsafe { &mut *self.slots.get() };
            let mut i = Self::start(pointer as u64);
            while slots[i] != 0 {
                if slots[i] == entry {
                    slots[i] = TOMBSTONE;
                    self.kept.set(self.kept.get() - 1);
                    return true;
                }
                i = (i + 1) % KEPT_SLOTS;
            }
            false
        }

        /// Drops the tombstones; full if the kept blocks still use more than half of the slots.
        unsafe fn compact(&self) {
            let slots = unsafe { &mut *self.slots.get() };
            let spare = unsafe { &mut *self.spare.get() };
            let mut n = 0;
            for slot in slots.iter_mut() {
                if *slot != 0 && *slot != TOMBSTONE {
                    spare[n] = *slot;
                    n += 1;
                }
                *slot = 0;
            }
            self.used.set(0);
            self.kept.set(0);
            if n > KEPT_SLOTS / 2 {
                self.full.set(true);
                return;
            }
            for entry in spare.iter().take(n) {
                let mut i = Self::start(entry & POINTER_MASK);
                while slots[i] != 0 {
                    i = (i + 1) % KEPT_SLOTS;
                }
                slots[i] = *entry;
            }
            self.used.set(n);
            self.kept.set(n);
        }
    }

    #[cfg(test)]
    mod tests {
        use std::sync::{Mutex, MutexGuard};

        use super::*;

        /// The tests share the table: one at a time
        static TABLE: Mutex<()> = Mutex::new(());

        /// The table, used directly (it is the same code the hooks run), emptied.
        fn fresh() -> (MutexGuard<'static, ()>, &'static LiveSet) {
            let guard = TABLE
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            unsafe {
                LIVE.reset();
                (*KEPT.slots.get()).fill(0);
                KEPT.used.set(0);
                KEPT.kept.set(0);
                KEPT.full.set(false);
            }
            (guard, &LIVE)
        }

        #[test]
        fn the_live_set_counts_what_the_window_did_not_free() {
            let (_guard, set) = fresh();
            unsafe {
                set.insert(0x1000);
                set.insert(0x2000);
                set.insert(0x3010);
                assert_eq!(set.live(), 3);
                assert!(set.remove(0x2000));
                // not a block of this window: the hook decides what it was
                assert!(!set.remove(0x9000));
                assert_eq!(set.live(), 2);
                assert_eq!(set.old_freed(), 0);
                set.remove(0x1000);
                set.remove(0x3010);
                assert_eq!(set.live(), 0);
                assert!(!set.overflowed());
                // a new window starts empty, whatever the last one left
                set.insert(0x4000);
                set.reset();
                assert_eq!(set.live(), 0);
                assert_eq!(set.old_freed(), 0);
                assert!(
                    !set.remove(0x4000),
                    "a block of the last window is not this one's"
                );
                assert_eq!(set.live(), 0);
            }
        }

        #[test]
        fn the_live_set_overflows_rather_than_forget_a_block() {
            let (_guard, set) = fresh();
            unsafe {
                for i in 0..LIVE_MAX_USED {
                    set.insert(0x10_0000 + 16 * i);
                }
                assert!(!set.overflowed());
                set.insert(0x9999_0000);
                assert!(
                    set.overflowed(),
                    "past half of the slots, the table gives up"
                );
                set.reset();
                set.insert(1 << 50);
                assert!(
                    set.overflowed(),
                    "a pointer beyond 48 bits cannot be tagged"
                );
                set.reset();
                assert!(!set.overflowed());
            }
        }

        /// A kept block is a replacement when a later window frees it; the fuzzer's own blocks (a
        /// trace freed in a window) are not; a block freed between two traces is forgotten.
        #[test]
        fn only_blocks_earlier_windows_kept_count_as_replaced() {
            let (_guard, set) = fresh();
            let window_frees = |pointer: usize| unsafe {
                if !set.remove(pointer) && KEPT.remove(pointer) {
                    set.count_replaced();
                }
            };
            unsafe {
                // window 1 keeps 0x7000
                set.insert(0x7000);
                set.for_each_live(|block| KEPT.insert(block));
                // window 2 frees it (replaced), frees a block of the fuzzer (not counted), keeps
                // one
                set.reset();
                window_frees(0x7000);
                window_frees(0x8000);
                set.insert(0x7100);
                assert_eq!((set.live(), set.old_freed()), (1, 1));
                set.for_each_live(|block| KEPT.insert(block));
                // freed between two traces: a later free of the address is not a replacement
                assert!(KEPT.remove(0x7100));
                set.reset();
                window_frees(0x7100);
                assert_eq!(set.old_freed(), 0);
            }
        }

        /// LeakSanitizer reads the table as memory: its entries are not addresses.
        #[test]
        fn kept_entries_are_not_pointers() {
            let (_guard, _) = fresh();
            unsafe {
                KEPT.insert(0x7fff_1234_5670);
                let slots = &*KEPT.slots.get();
                assert!(slots
                    .iter()
                    .all(|slot| *slot == 0 || *slot == TOMBSTONE || *slot >> 48 == KEPT_TAG >> 48));
                assert!(KEPT.remove(0x7fff_1234_5670));
            }
        }

        #[test]
        fn the_kept_table_compacts_its_tombstones() {
            let (_guard, _) = fresh();
            unsafe {
                // blocks freed at once: their tombstones are dropped
                for i in 0..KEPT_MAX_USED + 10 {
                    let block = 0x1000_0000 + 16 * i;
                    KEPT.insert(block);
                    KEPT.remove(block);
                }
                assert!(!KEPT.full.get());
                KEPT.insert(0x2000_0000);
                assert!(KEPT.remove(0x2000_0000));
            }
        }

        #[test]
        fn the_generations_wrap_around() {
            let (_guard, set) = fresh();
            unsafe {
                for _ in 0..(1 << 16) + 3 {
                    set.reset();
                }
                set.insert(0x5000);
                assert_eq!(set.live(), 1);
                set.remove(0x5000);
                assert_eq!(set.live(), 0);
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::{OracleState, Verdict};

    pub(super) fn arm() -> OracleState {
        OracleState::Unavailable("LeakSanitizer's hooks are used on Linux only".into())
    }

    pub(super) fn open(_enable: bool) -> bool {
        false
    }

    pub(super) fn close(_enabled: bool, _judge: bool) -> Verdict {
        Verdict::NotJudged
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// puffin's tests do not link the ASan runtime: windows judge nothing, and say so.
    #[test]
    fn without_the_asan_runtime_the_oracle_is_unavailable() {
        assert!(matches!(
            imp::arm(),
            OracleState::Unavailable(why) if why.contains("no ASan runtime")
        ));
        assert!(!imp::open(true));
    }
}
