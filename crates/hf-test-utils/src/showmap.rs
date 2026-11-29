//! Answer the batched `afl-showmap` command of a runtime test double.

use hf_core::runtime::SandboxOptions;

/// Whether `cmd` is the batch `hf_engine::showmap::build_showmap_batch_args`
/// builds.
#[must_use]
pub fn is_showmap_batch(cmd: &[String]) -> bool {
    cmd.first().is_some_and(|program| program == "sh")
        && cmd.get(3).is_some_and(|name| name == "showmap")
}

/// Write the map and exit status `answer` gives for each input of a batch into
/// the directory mounted for them. Returns whether `cmd` was a batch.
///
/// # Panics
/// Panics when a batch has no writable mount or the files cannot be written.
pub fn answer_showmap_batch(
    cmd: &[String],
    options: &SandboxOptions,
    answer: impl Fn(&str) -> (String, i32),
) -> bool {
    if !is_showmap_batch(cmd) {
        return false;
    }
    let maps = &options
        .extra_mounts
        .iter()
        .find(|mount| !mount.read_only)
        .expect("a batch mounts a writable map directory")
        .host_path;
    for (number, input) in cmd.iter().skip(7).enumerate() {
        let (map, exit) = answer(input);
        if !map.is_empty() {
            std::fs::write(maps.join(number.to_string()), map).unwrap();
        }
        std::fs::write(maps.join(format!("{number}.exit")), exit.to_string()).unwrap();
    }
    true
}
