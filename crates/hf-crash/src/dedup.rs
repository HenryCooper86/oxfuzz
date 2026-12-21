//! Deduplication of crashes: one finding per bug.
//!
//! The stack signature is the primary identity. Two more keys catch the same
//! bug under a different signature:
//!
//! - An unsymbolized crash line names the module by its full path
//!   (`/work/runs/<run>/input/harness+0x111dfc`), and that path differs per
//!   run; the module's base name and offset do not.
//! - When symbolization fails for some replays and not others, one report says
//!   `/work/utf8.c:31:27` and another `harness+0x111dfc` for the same faulting
//!   instruction. Replays run without ASLR, so the absolute addresses of the
//!   top frames still match; together with the sanitizer's class they identify
//!   the bug. The top frames of a leak are the allocator's, so a leak is compared
//!   by its whole stack.

use hf_core::crash::{Crash, CrashKind};

/// Deduplicate crashes, keeping one representative per bug.
///
/// Bugs are grouped exactly as [`bug_keys`] groups them, transitively through
/// [`identity_keys`]. The first crash of each bug is kept, except that the
/// first symbolized report replaces an unsymbolized one, so the finding that
/// survives names a source line where one is known. Groups appear in the order
/// of their first crash.
#[must_use]
pub fn dedup(crashes: Vec<Crash>) -> Vec<Crash> {
    let roots = group_roots(&crashes);
    let mut representative: std::collections::HashMap<usize, usize> =
        std::collections::HashMap::new();
    for (index, crash) in crashes.iter().enumerate() {
        match representative.get(&roots[index]) {
            None => {
                representative.insert(roots[index], index);
            }
            Some(&kept) => {
                if !is_symbolized(&crashes[kept]) && is_symbolized(crash) {
                    representative.insert(roots[index], index);
                }
            }
        }
    }
    let mut slots: Vec<Option<Crash>> = crashes.into_iter().map(Some).collect();
    let mut result = Vec::with_capacity(representative.len());
    for root in 0..slots.len() {
        if let Some(&index) = representative.get(&root) {
            result.extend(slots[index].take());
        }
    }
    result
}

/// One key per crash, equal for crashes that are the same bug: the id of the
/// first crash of its bug, grouping transitively through
/// [`identity_keys`]. A crash with no identity is its own group.
#[must_use]
pub fn bug_keys(crashes: &[Crash]) -> Vec<String> {
    let roots = group_roots(crashes);
    roots
        .iter()
        .map(|&root| crashes[root].id.to_string())
        .collect()
}

/// For each crash, the position of the first crash of its bug. Union-find over
/// crash positions; identity keys connect positions.
fn group_roots(crashes: &[Crash]) -> Vec<usize> {
    let mut parent: Vec<usize> = (0..crashes.len()).collect();
    let mut owner: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for (index, crash) in crashes.iter().enumerate() {
        for key in identity_keys(crash) {
            match owner.get(&key) {
                Some(&other) => {
                    let (a, b) = (root(&mut parent, index), root(&mut parent, other));
                    // The earlier position stays the root, so the group is
                    // named by the first crash of the bug in input order.
                    let (keep, drop) = if a < b { (a, b) } else { (b, a) };
                    parent[drop] = keep;
                }
                None => {
                    owner.insert(key, index);
                }
            }
        }
    }
    (0..crashes.len())
        .map(|index| root(&mut parent, index))
        .collect()
}

/// The union-find root of `index`, compressing the path on the way.
fn root(parent: &mut [usize], mut index: usize) -> usize {
    while parent[index] != index {
        parent[index] = parent[parent[index]];
        index = parent[index];
    }
    index
}

/// Every key under which `crash` is the same bug as another crash.
#[must_use]
pub fn identity_keys(crash: &Crash) -> Vec<String> {
    let mut keys = Vec::new();
    if !crash.stack_signature.is_empty() {
        keys.push(format!(
            "sig:{}",
            run_independent_signature(&crash.stack_signature)
        ));
    }
    if let Some(casr) = &crash.casr {
        // The innermost frames of a leak or an abort are the allocator's and
        // libc's `raise`/`abort`, the same addresses for every one of the
        // program; the project's frames lie further down.
        let compared = if matches!(crash.kind, CrashKind::Leak | CrashKind::Abort) {
            casr.stack.len()
        } else {
            2
        };
        let addresses: Vec<&str> = casr
            .stack
            .iter()
            .filter_map(|frame| frame_address(frame))
            .take(compared)
            .collect();
        if addresses.len() >= 2 {
            keys.push(format!(
                "pc:{}|{}",
                addresses.join("/"),
                casr.severity_short
            ));
        }
    }
    keys
}

/// `<dir>/module+0xOFF` becomes `module+0xOFF`; any other signature is kept.
/// The directory is the run's own, and a signature is compared across runs.
#[must_use]
pub fn run_independent_signature(signature: &str) -> &str {
    match signature.rsplit_once('/') {
        Some((_, tail)) if is_module_offset(tail) => tail,
        _ => signature,
    }
}

/// `harness+0x111dfc`: a module name, `+0x`, and hex digits.
pub(crate) fn is_module_offset(text: &str) -> bool {
    text.split_once("+0x").is_some_and(|(module, offset)| {
        !module.is_empty() && !offset.is_empty() && offset.chars().all(|c| c.is_ascii_hexdigit())
    })
}

/// The absolute address of a sanitizer frame line (`#0 0xaaaaaabb1dfc in ...`).
fn frame_address(frame: &str) -> Option<&str> {
    let mut fields = frame.split_whitespace();
    let index = fields.next()?;
    if !index.starts_with('#') {
        return None;
    }
    let address = fields.next()?;
    let digits = address.strip_prefix("0x")?;
    (!digits.is_empty() && digits.chars().all(|c| c.is_ascii_hexdigit())).then_some(address)
}

/// Whether the crash names a source location rather than a module offset.
fn is_symbolized(crash: &Crash) -> bool {
    let line = crash
        .casr
        .as_ref()
        .map_or(crash.stack_signature.as_str(), |casr| {
            casr.crashline.as_str()
        });
    !line.is_empty() && !is_module_offset(line.rsplit('/').next().unwrap_or(line))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use hf_core::crash::{CasrReport, Crash, CrashKind, CrashOrigin, CrashSeverity};
    use uuid::Uuid;

    use super::dedup;

    fn crash(crashline: &str, frames: &[&str]) -> Crash {
        Crash {
            control_replay: None,
            fault: None,
            source_excerpts: Vec::new(),
            reproduction: None,
            id: Uuid::new_v4(),
            run_id: Uuid::nil(),
            target_id: Uuid::nil(),
            input_path: PathBuf::from("/work/out/crash"),
            stack_signature: crashline.to_owned(),
            kind: CrashKind::Asan,
            summary: format!("heap-buffer-overflow(read) at {crashline}"),
            minimized: false,
            bug_report: None,
            casr: Some(CasrReport {
                severity: CrashSeverity::NotExploitable,
                severity_short: "heap-buffer-overflow(read)".to_owned(),
                crashline: crashline.to_owned(),
                stack: frames.iter().map(|frame| (*frame).to_owned()).collect(),
                cluster: None,
            }),
            origin: CrashOrigin::Target,
        }
    }

    /// The three findings one honggfuzz campaign on `utf8_decoder` reported for
    /// a single overflow: one symbolized, two not, from two run directories.
    #[test]
    fn symbolized_and_unsymbolized_reports_of_one_bug_are_one_finding() {
        let unsymbolized = |run: &str| {
            crash(
                &format!("/work/runs/{run}/input/harness+0x111dfc"),
                &[
                    &format!("    #0 0xaaaaaabb1dfc  (/work/runs/{run}/input/harness+0x111dfc) (BuildId: 6be2)"),
                    &format!("    #1 0xaaaaaabb1b90  (/work/runs/{run}/input/harness+0x111b90) (BuildId: 6be2)"),
                ],
            )
        };
        let symbolized = crash(
            "/work/utf8.c:31:27",
            &[
                "    #0 0xaaaaaabb1dfc in decode_utf8 /work/utf8.c:31:27",
                "    #1 0xaaaaaabb1b90 in LLVMFuzzerTestOneInput /work/harness.c:20:5",
            ],
        );

        let kept = dedup(vec![
            unsymbolized("6185ff24"),
            symbolized,
            unsymbolized("3da6fc31"),
        ]);

        assert_eq!(kept.len(), 1, "{kept:#?}");
        assert_eq!(kept[0].stack_signature, "/work/utf8.c:31:27");
    }

    #[test]
    fn separate_aborts_with_the_same_libc_frames_stay_separate() {
        let abort = |signature: &str, caller: &str| {
            let mut crash = crash(
                signature,
                &[
                    "    #0 0xffffbbf574b8  (/lib/aarch64-linux-gnu/libc.so.6+0x874b8)",
                    "    #1 0xffffbbf0cb38 in raise (/lib/aarch64-linux-gnu/libc.so.6+0x3cb38)",
                    "    #2 0xffffbbef7dfc in abort (/lib/aarch64-linux-gnu/libc.so.6+0x27dfc)",
                    caller,
                ],
            );
            crash.kind = CrashKind::Abort;
            crash.casr.as_mut().unwrap().severity_short = "AbortSignal".to_owned();
            crash
        };
        let first = abort("/work/a.c:3:1", "    #3 0xaaaab04b0518 in a /work/a.c:3:1");
        let second = abort("/work/b.c:9:1", "    #3 0xaaaab04b0900 in b /work/b.c:9:1");
        assert_eq!(dedup(vec![first.clone(), second]).len(), 2);
        let again = abort("/work/a.c:3:1", "    #3 0xaaaab04b0518 in a /work/a.c:3:1");
        assert_eq!(dedup(vec![first, again]).len(), 1);
    }

    /// A and B share nothing, but C shares a signature with A and the top frame
    /// addresses with B: all three are one bug, as `bug_keys` already says.
    #[test]
    fn dedup_groups_transitively_like_bug_keys() {
        let a = crash(
            "/work/a.c:1:1",
            &[
                "    #0 0x1000 in f /work/a.c:1:1",
                "    #1 0x2000 in g /work/a.c:2:1",
            ],
        );
        let b = crash(
            "/work/b.c:2:2",
            &[
                "    #0 0x3000 in h /work/b.c:2:2",
                "    #1 0x4000 in i /work/b.c:3:1",
            ],
        );
        let c = crash(
            "/work/a.c:1:1",
            &[
                "    #0 0x3000 in h /work/b.c:2:2",
                "    #1 0x4000 in i /work/b.c:3:1",
            ],
        );
        let crashes = vec![a, b, c];
        let keys = super::bug_keys(&crashes);
        assert!(keys.iter().all(|key| *key == keys[0]));
        let first = crashes[0].id;
        let kept = dedup(crashes);
        assert_eq!(kept.len(), 1, "{kept:#?}");
        assert_eq!(kept[0].id, first);
    }

    /// Triage groups findings across runs by this key; the two unsymbolized
    /// copies and the symbolized report of one overflow share it.
    #[test]
    fn findings_of_one_bug_share_a_bug_key() {
        let unsymbolized = |run: &str| {
            crash(
                &format!("/work/runs/{run}/input/harness+0x111dfc"),
                &[
                    &format!("    #0 0xaaaaaabb1dfc  (/work/runs/{run}/input/harness+0x111dfc)"),
                    &format!("    #1 0xaaaaaabb1b90  (/work/runs/{run}/input/harness+0x111b90)"),
                ],
            )
        };
        let symbolized = crash(
            "/work/utf8.c:31:27",
            &[
                "    #0 0xaaaaaabb1dfc in decode_utf8 /work/utf8.c:31:27",
                "    #1 0xaaaaaabb1b90 in LLVMFuzzerTestOneInput /work/harness.c:20:5",
            ],
        );
        let other = crash(
            "/work/b.c:20:1",
            &[
                "    #0 0xaaaaaabb3000 in b /work/b.c:20:1",
                "    #1 0xaaaaaabb2000 in main",
            ],
        );
        let crashes = vec![unsymbolized("a"), other, symbolized, unsymbolized("b")];
        let keys = super::bug_keys(&crashes);
        assert_eq!(keys[0], keys[2]);
        assert_eq!(keys[0], keys[3]);
        assert_ne!(keys[0], keys[1]);
        let mut raw = crash("", &[]);
        raw.casr = None;
        let mut second = raw.clone();
        second.id = Uuid::new_v4();
        let alone = super::bug_keys(&[raw, second]);
        assert_ne!(alone[0], alone[1], "no identity, no grouping");
    }

    #[test]
    fn distinct_bugs_stay_distinct() {
        let first = crash(
            "/work/a.c:10:1",
            &[
                "    #0 0xaaaaaabb1000 in a /work/a.c:10:1",
                "    #1 0xaaaaaabb2000 in main",
            ],
        );
        let second = crash(
            "/work/b.c:20:1",
            &[
                "    #0 0xaaaaaabb3000 in b /work/b.c:20:1",
                "    #1 0xaaaaaabb2000 in main",
            ],
        );
        assert_eq!(dedup(vec![first, second]).len(), 2);
    }

    #[test]
    fn crashes_without_any_identity_are_all_kept() {
        let mut raw = crash("", &[]);
        raw.casr = None;
        assert_eq!(dedup(vec![raw.clone(), raw]).len(), 2);
    }

    /// A signature is compared across runs (issue markers, SARIF, change
    /// comparison), so it must not name the run it came from.
    #[test]
    fn a_module_offset_signature_names_no_run_directory() {
        assert_eq!(
            super::run_independent_signature("/work/runs/4ea202a7/input/harness+0x89318"),
            "harness+0x89318"
        );
        for kept in ["/work/utf8.c:31:27", "out-of-memory-kill", "", "abc+0xzz"] {
            assert_eq!(super::run_independent_signature(kept), kept);
        }
    }
}
