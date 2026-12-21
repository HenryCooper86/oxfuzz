//! A host environment variable whose value is not UTF-8 must not stop oxfuzz
//! from spawning its helpers.
//!
//! In a file of its own: the test sets a variable on this process, and the
//! one test in this binary is the only reader of the environment.

#![cfg(unix)]

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;

#[test]
fn a_non_utf8_value_is_passed_through_and_a_non_utf8_credential_is_dropped() {
    let value = OsStr::from_bytes(b"/opt/caf\xe9");
    std::env::set_var("OXFUZZ_NON_UTF8_PROBE", value);
    std::env::set_var("OXFUZZ_NON_UTF8_TOKEN", OsStr::from_bytes(b"sk-\xff"));

    let scrubbed = hf_runtime::scrubbed_parent_env();

    assert_eq!(
        scrubbed.get(&OsString::from("OXFUZZ_NON_UTF8_PROBE")),
        Some(&value.to_os_string())
    );
    assert!(!scrubbed.contains_key(&OsString::from("OXFUZZ_NON_UTF8_TOKEN")));
    let command = hf_runtime::scrubbed_command("true");
    assert!(command
        .get_envs()
        .any(|(name, set)| name == "OXFUZZ_NON_UTF8_PROBE" && set == Some(value)));
}
