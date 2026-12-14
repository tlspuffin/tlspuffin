//! Helpers for asan

use std::env;
use std::ffi::CStr;

#[cfg(target_os = "linux")]
unsafe extern "C" fn iter_libs(
    info: *mut libc::dl_phdr_info,
    _size: libc::size_t,
    _data: *mut libc::c_void,
) -> libc::c_int {
    let library_name = CStr::from_ptr((*info).dlpi_name).to_str().unwrap();
    if library_name.contains("libasan") || library_name.contains("libclang_rt.asan") {
        1
    } else {
        0
    }
}

/// ASan's default options in a binary that links it, which ASAN_OPTIONS overrides: abort on an
/// error (so the fuzzer records the crash), leaks detected but never at exit (the leak oracle
/// checks after each trace, [`super::lsan`]; at exit, LeakSanitizer would check the whole process,
/// the fuzzer's memory and a forked child's parent included), and allocation stacks of the
/// allocator's caller only ([`LEAK_MALLOC_CONTEXT_SIZE`], the least LeakSanitizer reports a leak
/// with: a long campaign spends most of its time storing longer stacks).
pub const DEFAULT_OPTIONS: &CStr =
    c"abort_on_error=1:detect_leaks=1:leak_check_at_exit=0:malloc_context_size=2";

/// ASan's hook for [`DEFAULT_OPTIONS`], called only if the binary exports it, as release builds of
/// PUTs with ASan do. libafl_targets' `sanitizers_flags` feature, left off, would define another.
#[no_mangle]
pub extern "C" fn __asan_default_options() -> *const libc::c_char {
    DEFAULT_OPTIONS.as_ptr()
}

/// Whether the ASan runtime is linked into this process (libafl does not stub `__asan_init`).
pub fn asan_runtime_linked() -> bool {
    // SAFETY: dlsym with RTLD_DEFAULT and a NUL-terminated name only looks the symbol up.
    unsafe { !libc::dlsym(libc::RTLD_DEFAULT, c"__asan_init".as_ptr()).is_null() }
}

/// The default options a sanitizer runtime took from the hook `symbol` (`const char *(void)`): the
/// binary's or a library's definition, else the runtime's own (empty), else none.
fn default_options_of(symbol: &CStr) -> String {
    // SAFETY: the hooks are `const char *__<sanitizer>_default_options(void)`, static C strings.
    unsafe {
        let symbol = libc::dlsym(libc::RTLD_DEFAULT, symbol.as_ptr());
        if symbol.is_null() {
            return String::new();
        }
        let function = std::mem::transmute::<
            *mut libc::c_void,
            unsafe extern "C" fn() -> *const libc::c_char,
        >(symbol);
        let options = function();
        if options.is_null() {
            String::new()
        } else {
            CStr::from_ptr(options).to_string_lossy().into_owned()
        }
    }
}

/// The default options of the ASan runtime, in the order asan_flags.cpp parses them:
/// `__asan_default_options`, then `__ubsan_default_options` and `__lsan_default_options`, whose
/// parsers also set `abort_on_error`.
fn runtime_default_options() -> [String; 3] {
    [
        c"__asan_default_options",
        c"__ubsan_default_options",
        c"__lsan_default_options",
    ]
    .map(default_options_of)
}

/// ASan's own default of `abort_on_error` (sanitizer_flags.inc).
const ABORT_ON_ERROR_DEFAULT: bool = cfg!(any(target_vendor = "apple", target_os = "android"));

/// ASan's own default of `detect_leaks` (sanitizer_flags.inc: on, except on Apple platforms).
pub(crate) const DETECT_LEAKS_DEFAULT: bool = !cfg!(target_vendor = "apple");

/// ASan's own default of `leak_check_at_exit` (sanitizer_flags.inc).
pub(crate) const LEAK_CHECK_AT_EXIT_DEFAULT: bool = true;

/// ASan's own default of `malloc_context_size` (sanitizer_flags.inc).
pub(crate) const MALLOC_CONTEXT_SIZE_DEFAULT: i64 = 30;

/// The allocation stack LeakSanitizer needs to report a leak: it drops the leaks whose stack has no
/// caller of the allocator (`SuppressInvalid` in lsan_common.cpp, for blocks allocated in
/// coroutines), so `malloc_context_size` must be at least 2. With 2, ASan stores the caller's
/// address without unwinding the stack (`GET_STACK_TRACE` in asan_stack.h).
pub(crate) const LEAK_MALLOC_CONTEXT_SIZE: i64 = 2;

const SEPARATORS: [char; 6] = [' ', ',', ':', '\n', '\t', '\r'];

/// How deep `include` files may nest before a flag they could set counts as unknown.
const MAX_INCLUDE_DEPTH: usize = 8;

/// The last setting of the boolean flag `name` in `options`, parsed as ASan's flag parser does:
/// flags separated by spaces, commas, colons or newlines, a value quoted with `'` or `"` or up to
/// the next separator; `1`, `yes` and `true` mean true. An `include` or `include_if_exists` file is
/// read where it stands, as more options. `Some(None)`: the setting is unknown (an `include` file
/// that cannot be read, which stops ASan, or a path with ASan's `%` substitutions).
fn bool_flag(options: &str, name: &str) -> Option<Option<bool>> {
    bool_flag_in(options, name, &|path| std::fs::read_to_string(path).ok(), 0)
}

/// The last setting of the integer flag `name` in `options`, as [`bool_flag`] reads them:
/// `Some(None)` if it is unknown or not a number.
fn int_flag(options: &str, name: &str) -> Option<Option<i64>> {
    flag_in(options, name, &|path| std::fs::read_to_string(path).ok(), 0)
        .map(|value| value.and_then(|value| value.parse().ok()))
}

/// [`bool_flag`], with `read` for the contents of an included file.
fn bool_flag_in(
    options: &str,
    name: &str,
    read: &dyn Fn(&str) -> Option<String>,
    depth: usize,
) -> Option<Option<bool>> {
    flag_in(options, name, read, depth)
        .map(|value| value.map(|value| matches!(value.as_str(), "1" | "yes" | "true")))
}

/// The last value of the flag `name` in `options`, as written (see [`bool_flag`]).
fn flag_in(
    options: &str,
    name: &str,
    read: &dyn Fn(&str) -> Option<String>,
    depth: usize,
) -> Option<Option<String>> {
    let mut setting = None;
    let mut rest = options.trim_start_matches(SEPARATORS);
    while let Some((key, after)) = rest.split_once('=') {
        if key.contains(SEPARATORS) {
            break; // ASan stops the process at a flag without a value
        }
        let (value, next) = match after.chars().next() {
            Some(quote @ ('\'' | '"')) => match after[1..].split_once(quote) {
                Some(quoted) => quoted,
                None => break, // and at an unterminated quote
            },
            _ => after.split_at(after.find(SEPARATORS).unwrap_or(after.len())),
        };
        if key == name {
            setting = Some(Some(value.to_string()));
        } else if key == "include" || key == "include_if_exists" {
            if value.contains('%') || depth >= MAX_INCLUDE_DEPTH {
                setting = Some(None);
            } else {
                match read(value) {
                    Some(text) => {
                        if let Some(included) = flag_in(&text, name, read, depth + 1) {
                            setting = Some(included);
                        }
                    }
                    // ASan skips a missing include_if_exists file, and stops at a missing include
                    None if key == "include_if_exists" => {}
                    None => setting = Some(None),
                }
            }
        }
        rest = next.trim_start_matches(SEPARATORS);
    }
    setting
}

/// The value of a flag: `default`, then its setting in each option string (`setting`), in the order
/// ASan's flag parsers read them, a later setting overriding an earlier one; `None` if it is
/// unknown.
fn last_value<T: Copy>(
    sources: &[&str],
    default: T,
    setting: impl Fn(&str) -> Option<Option<T>>,
) -> Option<T> {
    let mut value = Some(default);
    for options in sources {
        if let Some(set) = setting(options) {
            value = set;
        }
    }
    value
}

/// The value of the boolean flag `name` (see [`last_value`]).
fn last_setting(sources: &[&str], name: &str, default: bool) -> Option<bool> {
    last_value(sources, default, |options| bool_flag(options, name))
}

/// Whether ASan aborts on an error: [`last_setting`] of `abort_on_error`.
fn aborts_on_error(sources: &[&str]) -> Option<bool> {
    last_setting(sources, "abort_on_error", ABORT_ON_ERROR_DEFAULT)
}

/// An environment variable as a string, empty if unset.
fn env_options(name: &str) -> String {
    env::var_os(name)
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned()
}

/// The option strings of the ASan runtime in the order asan_flags.cpp reads them: the default
/// options of ASan, UBSan and LSan, then the variables of ASan, LSan and UBSan. The LSan and UBSan
/// parsers also read the common flags (`abort_on_error`, `detect_leaks`, `leak_check_at_exit`).
fn option_sources() -> [String; 6] {
    let [asan, lsan, ubsan] = ["ASAN_OPTIONS", "LSAN_OPTIONS", "UBSAN_OPTIONS"].map(env_options);
    let [asan_defaults, ubsan_defaults, lsan_defaults] = runtime_default_options();
    [
        asan_defaults,
        ubsan_defaults,
        lsan_defaults,
        asan,
        lsan,
        ubsan,
    ]
}

/// The value the ASan runtime of this process took for the common boolean flag `name`, whose
/// default is `default`; `None` if it is unknown (see [`bool_flag`]).
pub(crate) fn runtime_flag(name: &str, default: bool) -> Option<bool> {
    let sources = option_sources();
    let sources: Vec<&str> = sources.iter().map(String::as_str).collect();
    last_setting(&sources, name, default)
}

/// The value the ASan runtime of this process took for the common integer flag `name`, whose
/// default is `default`; `None` if it is unknown.
pub(crate) fn runtime_int_flag(name: &str, default: i64) -> Option<i64> {
    let sources = option_sources();
    let sources: Vec<&str> = sources.iter().map(String::as_str).collect();
    last_value(&sources, default, |options| int_flag(options, name))
}

/// Whether the ASan runtime of this process checks for leaks when the process exits (`None`: no
/// runtime, or unknown).
pub fn leak_check_at_exit() -> Option<bool> {
    if !asan_runtime_linked() || runtime_flag("detect_leaks", DETECT_LEAKS_DEFAULT) != Some(true) {
        return None;
    }
    runtime_flag("leak_check_at_exit", LEAK_CHECK_AT_EXIT_DEFAULT)
}

/// Why this process must not fuzz, if ASan is linked and does not abort on an error: an ASan
/// report would end a client with `exit()`, which the fuzzer neither records nor restarts.
pub fn asan_abort_on_error_problem() -> Option<String> {
    let [asan_defaults, ubsan_defaults, lsan_defaults, asan, lsan, ubsan] = option_sources();
    if !asan_runtime_linked()
        || aborts_on_error(&[
            &asan_defaults,
            &ubsan_defaults,
            &lsan_defaults,
            &asan,
            &lsan,
            &ubsan,
        ]) == Some(true)
    {
        return None;
    }
    Some(format!(
        "ASan's abort_on_error is off or unknown, so the fuzzer would miss ASan's reports. Set \
         abort_on_error=1 in ASAN_OPTIONS (now \"{asan}\"), after any include, and not to 0 in \
         LSAN_OPTIONS (\"{lsan}\") or UBSAN_OPTIONS (\"{ubsan}\"), e.g. \
         ASAN_OPTIONS=verify_asan_link_order=1:detect_leaks=1:leak_check_at_exit=0:abort_on_error=1. \
         The runtime's \
         default options: ASan \"{asan_defaults}\", UBSan \"{ubsan_defaults}\", LSan \
         \"{lsan_defaults}\"."
    ))
}

#[cfg(not(target_os = "linux"))]
pub const fn asan_info() {}

#[cfg(target_os = "linux")]
pub fn asan_info() {
    unsafe {
        if libc::dl_iterate_phdr(Some(iter_libs), std::ptr::null_mut()) > 0 {
            log::info!("Running with shared ASAN support.",)
        } else {
            log::info!("Running WITHOUT shared ASAN support.")
        }
    }

    log::info!(
        "ASAN env options: {}",
        env::var("ASAN_OPTIONS").unwrap_or_default(),
    );

    log::info!(
        "ASAN default options: {} (the runtime took \"{}\")",
        DEFAULT_OPTIONS.to_string_lossy(),
        runtime_default_options()[0],
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_boolean_flag_is_its_last_setting() {
        let flag = |options| bool_flag(options, "abort_on_error");
        assert_eq!(flag("abort_on_error=1"), Some(Some(true)));
        assert_eq!(flag("detect_leaks=0:abort_on_error=0"), Some(Some(false)));
        assert_eq!(
            flag("abort_on_error=1,abort_on_error=false"),
            Some(Some(false))
        );
        assert_eq!(flag("abort_on_error=yes detect_leaks=0"), Some(Some(true)));
        assert_eq!(
            flag("abort_on_error=true\nhalt_on_error=0"),
            Some(Some(true))
        );
        assert_eq!(flag("abort_on_error='1'"), Some(Some(true)));
        assert_eq!(flag("abort_on_errors=1:xabort_on_error=1"), None);
        assert_eq!(flag(""), None);
    }

    #[test]
    fn a_quoted_value_is_one_value() {
        let flag = |options| bool_flag(options, "abort_on_error");
        assert_eq!(
            flag("abort_on_error=0:log_path='report:abort_on_error=1'"),
            Some(Some(false))
        );
        assert_eq!(
            flag("abort_on_error=1 log_path=\"a b,abort_on_error=0\" detect_leaks=0"),
            Some(Some(true))
        );
    }

    #[test]
    fn an_include_is_read_where_it_stands() {
        let files = |path: &str| match path {
            "/opts/abort" => Some("abort_on_error=1".to_string()),
            "/opts/no-abort" => Some("detect_leaks=0:abort_on_error=0".to_string()),
            "/opts/nested" => Some("include=/opts/no-abort".to_string()),
            "/opts/loop" => Some("include=/opts/loop".to_string()),
            "/opts/other" => Some("detect_leaks=0".to_string()),
            _ => None,
        };
        let flag = |options| bool_flag_in(options, "abort_on_error", &files, 0);
        assert_eq!(
            flag("abort_on_error=1:include=/opts/no-abort"),
            Some(Some(false))
        );
        assert_eq!(
            flag("include=/opts/no-abort:abort_on_error=1"),
            Some(Some(true))
        );
        assert_eq!(
            flag("abort_on_error=0:include=/opts/nested"),
            Some(Some(false))
        );
        assert_eq!(flag("include_if_exists=/opts/abort"), Some(Some(true)));
        // a file without the flag leaves the setting before it
        assert_eq!(
            flag("abort_on_error=1:include=/opts/other"),
            Some(Some(true))
        );
        // ASan skips a missing include_if_exists, and stops at a missing include
        assert_eq!(
            flag("abort_on_error=1:include_if_exists=/opts/missing"),
            Some(Some(true))
        );
        assert_eq!(flag("include_if_exists=/opts/missing"), None);
        assert_eq!(flag("abort_on_error=1:include=/opts/missing"), Some(None));
        // ASan's %b and %p substitutions, and includes nested too deep, are unknown
        assert_eq!(
            flag("abort_on_error=1:include_if_exists=/opts/%b.opts"),
            Some(None)
        );
        assert_eq!(flag("abort_on_error=1:include=/opts/loop"), Some(None));
    }

    /// The audit's case (F-05): a missing include_if_exists file is no reason to refuse to fuzz.
    #[test]
    fn a_missing_optional_include_keeps_the_default_options() {
        let defaults = DEFAULT_OPTIONS.to_str().unwrap();
        assert_eq!(
            aborts_on_error(&[
                defaults,
                "",
                "",
                "include_if_exists=/nonexistent/asan.opts",
                "",
                ""
            ]),
            Some(true)
        );
    }

    /// The audit's case (F-05): UBSan's and LSan's default options come after ASan's.
    #[test]
    fn the_ubsan_and_lsan_default_options_override_asans() {
        let defaults = DEFAULT_OPTIONS.to_str().unwrap();
        assert_eq!(aborts_on_error(&[defaults, "", "", "", "", ""]), Some(true));
        assert_eq!(
            aborts_on_error(&[defaults, "abort_on_error=0", "", "", "", ""]),
            Some(false)
        );
        assert_eq!(
            aborts_on_error(&[defaults, "", "abort_on_error=0", "", "", ""]),
            Some(false)
        );
        // ASAN_OPTIONS comes after all of them
        assert_eq!(
            aborts_on_error(&[defaults, "abort_on_error=0", "", "abort_on_error=1", "", ""]),
            Some(true)
        );
    }

    #[test]
    fn later_option_strings_override_earlier_ones() {
        let default = Some(ABORT_ON_ERROR_DEFAULT);
        assert_eq!(aborts_on_error(&["", "", "", ""]), default);
        assert_eq!(aborts_on_error(&["", "detect_leaks=0"]), default);
        assert_eq!(
            aborts_on_error(&["abort_on_error=1:detect_leaks=0", ""]),
            Some(true)
        );
        assert_eq!(
            aborts_on_error(&["abort_on_error=1", "abort_on_error=0"]),
            Some(false)
        );
        assert_eq!(
            aborts_on_error(&[
                "",
                "verify_asan_link_order=1:detect_leaks=0:abort_on_error=1"
            ]),
            Some(true)
        );
        // UBSAN_OPTIONS after ASAN_OPTIONS
        assert_eq!(
            aborts_on_error(&["", "abort_on_error=1", "", "abort_on_error=0"]),
            Some(false)
        );
        assert_eq!(
            aborts_on_error(&["abort_on_error=1", "include=/nonexistent/asan.opts"]),
            None
        );
    }

    #[test]
    fn the_default_options_are_those_fuzzing_needs() {
        let defaults = DEFAULT_OPTIONS.to_str().unwrap();
        assert_eq!(aborts_on_error(&[defaults, ""]), Some(true));
        // the leak oracle needs detect_leaks from the start, and no check of the whole process at
        // exit
        assert_eq!(bool_flag(defaults, "detect_leaks"), Some(Some(true)));
        assert_eq!(bool_flag(defaults, "leak_check_at_exit"), Some(Some(false)));
        // the caller of the allocator only: LeakSanitizer drops the leaks without it
        assert_eq!(
            int_flag(defaults, "malloc_context_size"),
            Some(Some(LEAK_MALLOC_CONTEXT_SIZE))
        );
        // ASAN_OPTIONS still overrides them
        assert_eq!(
            aborts_on_error(&[defaults, "abort_on_error=0"]),
            Some(false)
        );
    }

    #[test]
    fn an_integer_flag_is_its_last_number() {
        assert_eq!(
            int_flag("malloc_context_size=30", "malloc_context_size"),
            Some(Some(30))
        );
        assert_eq!(
            int_flag(
                "malloc_context_size=0:malloc_context_size=2",
                "malloc_context_size"
            ),
            Some(Some(2))
        );
        assert_eq!(
            int_flag("malloc_context_size=x", "malloc_context_size"),
            Some(None)
        );
        assert_eq!(int_flag("detect_leaks=1", "malloc_context_size"), None);
        let size = |sources: &[&str]| {
            last_value(sources, MALLOC_CONTEXT_SIZE_DEFAULT, |options| {
                int_flag(options, "malloc_context_size")
            })
        };
        assert_eq!(size(&["", ""]), Some(30));
        // the release binaries' defaults, which the scripts' ASAN_OPTIONS do not override
        assert_eq!(
            size(&[DEFAULT_OPTIONS.to_str().unwrap(), "abort_on_error=1"]),
            Some(LEAK_MALLOC_CONTEXT_SIZE)
        );
    }

    /// The common flags of the leak oracle are read like `abort_on_error`: from ASan's defaults,
    /// the option strings in order, a later setting winning; LSAN_OPTIONS sets them too.
    #[test]
    fn the_leak_flags_are_their_last_setting() {
        let defaults = DEFAULT_OPTIONS.to_str().unwrap();
        let detect = |sources: &[&str]| last_setting(sources, "detect_leaks", DETECT_LEAKS_DEFAULT);
        let at_exit = |sources: &[&str]| {
            last_setting(sources, "leak_check_at_exit", LEAK_CHECK_AT_EXIT_DEFAULT)
        };
        assert_eq!(detect(&[]), Some(DETECT_LEAKS_DEFAULT));
        assert_eq!(at_exit(&[]), Some(true));
        assert_eq!(detect(&[defaults, "", "", "", "", ""]), Some(true));
        assert_eq!(at_exit(&[defaults, "", "", "", "", ""]), Some(false));
        // ASAN_OPTIONS=detect_leaks=0 turns the oracle off
        assert_eq!(
            detect(&[defaults, "", "", "detect_leaks=0:abort_on_error=1", "", ""]),
            Some(false)
        );
        // LSAN_OPTIONS comes after ASAN_OPTIONS
        assert_eq!(
            detect(&[defaults, "", "", "detect_leaks=0", "detect_leaks=1", ""]),
            Some(true)
        );
        // the scripts' options before this change: no oracle, checks at exit by default
        assert_eq!(
            detect(&["", "", "", "abort_on_error=1:detect_leaks=0", "", ""]),
            Some(false)
        );
        assert_eq!(
            at_exit(&["", "", "", "abort_on_error=1:detect_leaks=0", "", ""]),
            Some(true)
        );
        assert_eq!(
            detect(&[defaults, "include=/nonexistent/asan.opts", "", "", "", ""]),
            None
        );
    }

    #[test]
    fn without_the_asan_runtime_nothing_is_refused() {
        // puffin's tests do not link the ASan runtime
        assert!(!asan_runtime_linked());
        assert_eq!(asan_abort_on_error_problem(), None);
    }
}
