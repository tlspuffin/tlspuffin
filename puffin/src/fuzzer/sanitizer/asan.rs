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
/// error (so the fuzzer records the crash), no leak check, and no allocation stacks (a long
/// campaign otherwise spends most of its time storing them).
pub const DEFAULT_OPTIONS: &CStr = c"abort_on_error=1:detect_leaks=0:malloc_context_size=0";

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

/// The default options the ASan runtime took: those of the `__asan_default_options` it resolved.
fn runtime_default_options() -> String {
    // SAFETY: the symbol is `const char *__asan_default_options(void)`, a static C string.
    unsafe {
        let symbol = libc::dlsym(libc::RTLD_DEFAULT, c"__asan_default_options".as_ptr());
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

/// ASan's own default of `abort_on_error` (sanitizer_flags.inc).
const ABORT_ON_ERROR_DEFAULT: bool = cfg!(any(target_vendor = "apple", target_os = "android"));

const SEPARATORS: [char; 6] = [' ', ',', ':', '\n', '\t', '\r'];

/// The last setting of the boolean flag `name` in `options`, parsed as ASan's flag parser does:
/// flags separated by spaces, commas, colons or newlines, a value quoted with `'` or `"` or up to
/// the next separator; `1`, `yes` and `true` mean true. `Some(None)`: an `include` after it may set
/// it.
fn bool_flag(options: &str, name: &str) -> Option<Option<bool>> {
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
            setting = Some(Some(matches!(value, "1" | "yes" | "true")));
        } else if key == "include" || key == "include_if_exists" {
            setting = Some(None);
        }
        rest = next.trim_start_matches(SEPARATORS);
    }
    setting
}

/// Whether ASan aborts on an error: its default, then each option string in the order ASan's flag
/// parsers read them, a later setting overriding an earlier one; `None` if an `include` hides it.
fn aborts_on_error(sources: &[&str]) -> Option<bool> {
    let mut aborts = Some(ABORT_ON_ERROR_DEFAULT);
    for options in sources {
        if let Some(setting) = bool_flag(options, "abort_on_error") {
            aborts = setting;
        }
    }
    aborts
}

/// An environment variable as a string, empty if unset.
fn env_options(name: &str) -> String {
    env::var_os(name)
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned()
}

/// Why this process must not fuzz, if ASan is linked and does not abort on an error: an ASan
/// report would end a client with `exit()`, which the fuzzer neither records nor restarts.
pub fn asan_abort_on_error_problem() -> Option<String> {
    // the order of asan_flags.cpp: the LSan and UBSan parsers also set abort_on_error
    let [asan, lsan, ubsan] = ["ASAN_OPTIONS", "LSAN_OPTIONS", "UBSAN_OPTIONS"].map(env_options);
    let defaults = runtime_default_options();
    if !asan_runtime_linked() || aborts_on_error(&[&defaults, &asan, &lsan, &ubsan]) == Some(true) {
        return None;
    }
    Some(format!(
        "ASan's abort_on_error is off or unknown, so the fuzzer would miss ASan's reports. Set \
         abort_on_error=1 in ASAN_OPTIONS (now \"{asan}\"), after any include, and not to 0 in \
         LSAN_OPTIONS (\"{lsan}\") or UBSAN_OPTIONS (\"{ubsan}\"), e.g. \
         ASAN_OPTIONS=verify_asan_link_order=1:detect_leaks=0:abort_on_error=1."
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
        runtime_default_options(),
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
    fn an_include_after_the_last_setting_hides_it() {
        let flag = |options| bool_flag(options, "abort_on_error");
        assert_eq!(flag("abort_on_error=1:include=/tmp/asan.opts"), Some(None));
        assert_eq!(flag("include_if_exists=/tmp/asan.opts"), Some(None));
        assert_eq!(
            flag("include=/tmp/asan.opts:abort_on_error=1"),
            Some(Some(true))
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
            aborts_on_error(&["abort_on_error=1", "include=/tmp/asan.opts"]),
            None
        );
    }

    #[test]
    fn the_default_options_are_those_fuzzing_needs() {
        let defaults = DEFAULT_OPTIONS.to_str().unwrap();
        assert_eq!(aborts_on_error(&[defaults, ""]), Some(true));
        assert_eq!(bool_flag(defaults, "detect_leaks"), Some(Some(false)));
        assert!(defaults
            .split(':')
            .any(|flag| flag == "malloc_context_size=0"));
        // ASAN_OPTIONS still overrides them
        assert_eq!(
            aborts_on_error(&[defaults, "abort_on_error=0"]),
            Some(false)
        );
    }

    #[test]
    fn without_the_asan_runtime_nothing_is_refused() {
        // puffin's tests do not link the ASan runtime
        assert!(!asan_runtime_linked());
        assert_eq!(asan_abort_on_error_problem(), None);
    }
}
