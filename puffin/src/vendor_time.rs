//! The time a trace execution spends in its PUTs ("vendor time"), apart from puffin's own work.
//!
//! A trace's execution time is the evaluation of its terms (puffin, in Rust) plus the PUTs' work on
//! what they are delivered. An expensive term (a nested signature or exchange hash) can make the
//! evaluation alone take seconds, which a per-execution timeout then reports as a `Timeout`
//! objective although the library was fast. The trace's calls into its agents' PUTs (spawn, reset,
//! `add_to_inbound`, `progress`, `take_message_from_outbound`: `crate::trace`) add their wall-clock
//! time here, per thread; term evaluation, knowledge extraction and the claim checks are left out.
//! "Vendor" includes the harness's C glue (buffers, sockets, its progress loop), not only the
//! library: enough to tell a slow library from a slow term. `execute --time` prints it
//! (`crate::execution::TimedRunner`).

use std::cell::Cell;
use std::time::{Duration, Instant};

thread_local! {
    static VENDOR_NANOS: Cell<u128> = const { Cell::new(0) };
}

/// Count from zero on this thread.
pub fn reset() {
    VENDOR_NANOS.with(|n| n.set(0));
}

/// The vendor time counted on this thread since the last [`reset`].
pub fn read() -> Duration {
    let nanos = VENDOR_NANOS.with(Cell::get);
    Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
}

/// Run `call`, a call into a PUT, and count its time.
pub fn time<R>(call: impl FnOnce() -> R) -> R {
    let start = Instant::now();
    let result = call();
    let elapsed = start.elapsed().as_nanos();
    VENDOR_NANOS.with(|n| n.set(n.get().saturating_add(elapsed)));
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_only_the_timed_calls() {
        reset();
        assert_eq!(read(), Duration::ZERO);
        std::thread::sleep(Duration::from_millis(20)); // not a PUT call: not counted
        assert_eq!(read(), Duration::ZERO);
        let x = time(|| {
            std::thread::sleep(Duration::from_millis(5));
            7
        });
        assert_eq!(x, 7);
        let once = read();
        assert!(
            once >= Duration::from_millis(5) && once < Duration::from_millis(20),
            "{once:?}"
        );
        time(|| std::thread::sleep(Duration::from_millis(5)));
        assert!(read() >= once + Duration::from_millis(5));
        reset();
        assert_eq!(read(), Duration::ZERO);
        // per thread
        time(|| std::thread::sleep(Duration::from_millis(1)));
        std::thread::spawn(|| assert_eq!(read(), Duration::ZERO))
            .join()
            .unwrap();
    }
}
