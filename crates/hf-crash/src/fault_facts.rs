//! What a sanitizer measured about a fault, and what a managed runtime printed
//! about an uncaught exception.
//!
//! A sanitizer report states how many bytes were accessed, where the address
//! lies relative to its object, and which code allocated and freed that
//! object. That is usually the difference between naming a root cause and
//! guessing at one, so it is parsed once, here, and carried on the crash.
//!
//! The log is untrusted program output: every captured string is bounded and
//! every number that does not parse drops its field.

use std::sync::OnceLock;

use hf_core::crash::{
    FaultAccess, FaultFacts, FaultFrame, FaultPosition, FaultRegion, FaultRegionKind,
};
use regex::{Captures, Regex};

use crate::frames::{frame_origin, parse_frames, FrameOrigin};

/// Project frames kept per stack. Deeper frames are in the stack trace.
const MAX_FRAMES: usize = 4;

/// Characters kept of a class, a function, and a variable name.
const MAX_NAME_CHARS: usize = 80;

/// Characters kept of a source path. A longer one drops its frame: half a path
/// names the wrong file.
pub(crate) const MAX_PATH_CHARS: usize = 512;

/// Characters kept of a one-line explanation.
const MAX_DETAIL_CHARS: usize = 300;

/// Lines that end the stack of the faulting access. What follows describes the
/// object, its history, or another thread.
const ACCESS_STACK_END: [&str; 6] = [
    " is located ",
    "allocated by thread",
    "freed by thread",
    "Uninitialized value was",
    "SUMMARY:",
    "Previous ",
];

fn pattern(cell: &'static OnceLock<Regex>, source: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(source).expect("pattern is a compile-time constant"))
}

fn bounded(text: &str, max_chars: usize) -> String {
    text.trim().chars().take(max_chars).collect()
}

/// Parse the sanitizer's own measurements out of `log`.
///
/// A managed runtime measures no memory; of an uncaught exception or a bug
/// detector's finding it prints the class and the stack, and those are the
/// facts.
///
/// `None` when neither describes a fault in it: a plain signal, a trace that
/// names no project or harness line, or ordinary program output.
#[must_use]
pub fn fault_facts(log: &str) -> Option<FaultFacts> {
    let Some(log) = sanitizer_report(log) else {
        return managed_facts(log);
    };
    let (class, detail) = class_and_detail(log)?;
    let leak = class == "memory-leak";
    let allocation = if leak {
        leak_record(log)
    } else {
        section_after(
            log,
            &[
                "allocated by thread",
                "Uninitialized value was created by a heap allocation",
            ],
        )
    };
    let (access, access_size) = access(log);
    Some(FaultFacts {
        region: region(log, allocation),
        near_null: log.contains("Hint: address points to the zero page"),
        access_frames: if leak {
            Vec::new()
        } else {
            project_frames(access_section(log))
        },
        allocation_frames: allocation.map(project_frames).unwrap_or_default(),
        free_frames: section_after(log, &["freed by thread"])
            .map(project_frames)
            .unwrap_or_default(),
        class,
        access,
        access_size,
        detail,
    })
}

/// The class and the stack a managed runtime printed, when `log` holds no
/// sanitizer frame: those decide the layer and the location, and the facts
/// follow the same report.
fn managed_facts(log: &str) -> Option<FaultFacts> {
    if !parse_frames(log).is_empty() {
        return None;
    }
    let trace = crate::managed::trace(log)?;
    let access_frames: Vec<FaultFrame> = trace
        .frames
        .into_iter()
        .filter_map(|frame| {
            let (file, line) = frame.place?;
            Some(FaultFrame {
                function: bounded(&frame.function, MAX_NAME_CHARS),
                file,
                line,
                harness: frame.harness,
            })
        })
        .take(MAX_FRAMES)
        .collect();
    (!access_frames.is_empty()).then(|| FaultFacts {
        class: bounded(&trace.class, MAX_NAME_CHARS),
        access: None,
        access_size: None,
        region: None,
        near_null: false,
        detail: None,
        access_frames,
        allocation_frames: Vec::new(),
        free_frames: Vec::new(),
    })
}

/// `log` from the sanitizer's first line on. The program writes to the same
/// stream, so anything before that line is its own output. `None` when no
/// sanitizer reported.
#[must_use]
pub fn sanitizer_report(log: &str) -> Option<&str> {
    static START: OnceLock<Regex> = OnceLock::new();
    pattern(
        &START,
        r"(?m)^(?:.*?(?:ERROR|WARNING): (?:Address|Leak|Memory)Sanitizer: |\S.*?:\d+:\d+: runtime error: )",
    )
    .find(log)
    .map(|found| &log[found.start()..])
}

/// The project's own frames of the failure `log` reports, innermost first and
/// down to the harness: where a leak was allocated, where an allocation above
/// libFuzzer's limit was asked for, and otherwise where the program was
/// stopped. Empty when the report names none, or there is none.
///
/// An abort is raised inside the runtime and a leaked object is allocated
/// there, so the innermost frames of the raw stack say little about either.
#[must_use]
pub fn project_stack(log: &str) -> Vec<FaultFrame> {
    const LIBFUZZER_SIGNAL: &str = "ERROR: libFuzzer: deadly signal";
    let stack = match sanitizer_report(log) {
        Some(report) => leak_record(report).unwrap_or_else(|| access_section(report)),
        None => log.find(LIBFUZZER_SIGNAL).map_or_else(
            || out_of_memory_stack(log).unwrap_or(""),
            |start| paragraph(&log[start..]),
        ),
    };
    project_frames(stack)
}

/// The stack of libFuzzer's own report of an allocation above its limit. A
/// hint about the limit and a blank line stand between the header and the
/// frames, which start with the allocator's and libFuzzer's own.
fn out_of_memory_stack(log: &str) -> Option<&str> {
    const LIBFUZZER_OUT_OF_MEMORY: &str = "ERROR: libFuzzer: out-of-memory";
    let report = &log[log.find(LIBFUZZER_OUT_OF_MEMORY)?..];
    let frames = &report[report.find("#0 ")?..];
    Some(paragraph(frames))
}

/// The sanitizer's report in `log` as another reader needs it: through its
/// summary line, at most `max_lines` long, without frames that name no source.
///
/// Those frames belong to the runtime and the fuzzer. All they carry is an
/// offset in this one binary, which a rebuilt one does not share.
#[must_use]
pub fn readable_report(log: &str, max_lines: usize) -> Option<String> {
    static MODULE: OnceLock<Regex> = OnceLock::new();
    static FRAME: OnceLock<Regex> = OnceLock::new();
    let module = pattern(&MODULE, r" \((?:[^()]*\+0x[0-9a-f]+|BuildId: [0-9a-f]+)\)");
    let frame = pattern(&FRAME, r"^\s*#\d+ ");
    let mut lines = Vec::new();
    for line in sanitizer_report(log)?
        .lines()
        .filter(|line| !(frame.is_match(line) && module.is_match(line)))
        .take(max_lines)
    {
        lines.push(module.replace_all(line, "").into_owned());
        if line.starts_with("SUMMARY:") {
            break;
        }
    }
    Some(lines.join("\n"))
}

/// The sanitizer's class name, and its explanation where the class alone does
/// not say what happened.
fn class_and_detail(log: &str) -> Option<(String, Option<String>)> {
    static HEADER: OnceLock<Regex> = OnceLock::new();
    static UBSAN: OnceLock<Regex> = OnceLock::new();
    static LEAKED: OnceLock<Regex> = OnceLock::new();
    if let Some(header) = pattern(
        &HEADER,
        r"(?m)^.*?(?:ERROR|WARNING): (?:Address|Leak|Memory)Sanitizer: (.+)$",
    )
    .captures(log)
    {
        let message = header[1].trim();
        if message.starts_with("detected memory leaks") {
            let total = pattern(
                &LEAKED,
                r"(?m)^SUMMARY: \w+Sanitizer: (\d+ byte\(s\) leaked in \d+ allocation\(s\))",
            )
            .captures(log)
            .map(|captures| captures[1].to_owned());
            return Some(("memory-leak".to_owned(), total));
        }
        if message.starts_with("attempting double-free") {
            return Some(("double-free".to_owned(), None));
        }
        if message.starts_with("attempting free on address") {
            return Some(("bad-free".to_owned(), None));
        }
        if message.starts_with("requested allocation size") {
            return Some((
                "allocation-size-too-big".to_owned(),
                Some(bounded(message, MAX_DETAIL_CHARS)),
            ));
        }
        // `alloc-dealloc-mismatch (malloc vs operator delete) on 0x...` and
        // `negative-size-param: (size=-1)` explain themselves in parentheses.
        let described = message.split(" on ").next().unwrap_or(message);
        let (name, note) = described
            .split_once('(')
            .map_or((described, None), |(name, note)| {
                (name, Some(note.trim_end_matches(')')))
            });
        return Some((
            bounded(name.trim().trim_end_matches(':'), MAX_NAME_CHARS),
            note.map(|note| bounded(note, MAX_DETAIL_CHARS)),
        ));
    }
    let ubsan = pattern(&UBSAN, r"(?m)^\S.*?:\d+:\d+: runtime error: (.+)$").captures(log)?;
    Some((
        "undefined-behavior".to_owned(),
        Some(bounded(&ubsan[1], MAX_DETAIL_CHARS)),
    ))
}

fn access(log: &str) -> (Option<FaultAccess>, Option<u64>) {
    static SIZED: OnceLock<Regex> = OnceLock::new();
    static SIGNAL: OnceLock<Regex> = OnceLock::new();
    let kind = |word: &str| match word {
        "READ" => FaultAccess::Read,
        _ => FaultAccess::Write,
    };
    if let Some(captures) =
        pattern(&SIZED, r"(?m)^\s*(READ|WRITE) of size (\d+) at 0x").captures(log)
    {
        return (Some(kind(&captures[1])), captures[2].parse().ok());
    }
    (
        pattern(
            &SIGNAL,
            r"The signal is caused by a (READ|WRITE) memory access",
        )
        .captures(log)
        .map(|captures| kind(&captures[1])),
        None,
    )
}

/// The object the faulting address was measured against.
fn region(log: &str, allocation: Option<&str>) -> Option<FaultRegion> {
    static HEAP: OnceLock<Regex> = OnceLock::new();
    static GLOBAL: OnceLock<Regex> = OnceLock::new();
    let heap = pattern(
        &HEAP,
        r"is located (\d+) bytes (before|after|inside of|to the left of|to the right of) (\d+)-byte region",
    );
    if let Some(captures) = heap.captures(log) {
        return Some(FaultRegion {
            kind: FaultRegionKind::Heap,
            name: None,
            size: captures[3].parse().ok()?,
            position: position(&captures[2]),
            distance: captures[1].parse().ok()?,
            engine_input: allocation.is_some_and(allocated_by_engine),
        });
    }
    let global = pattern(
        &GLOBAL,
        r"is located (\d+) bytes (before|after|inside of|to the left of|to the right of) global variable '([^']*)' .*?of size (\d+)",
    );
    if let Some(captures) = global.captures(log) {
        return Some(FaultRegion {
            kind: FaultRegionKind::Global,
            name: Some(bounded(&captures[3], MAX_NAME_CHARS)),
            size: captures[4].parse().ok()?,
            position: position(&captures[2]),
            distance: captures[1].parse().ok()?,
            engine_input: false,
        });
    }
    stack_region(log)
}

/// The stack variable `ASan` marks with `<== Memory access at offset N`.
fn stack_region(log: &str) -> Option<FaultRegion> {
    static STACK: OnceLock<Regex> = OnceLock::new();
    let captures: Captures<'_> = pattern(
        &STACK,
        r"(?m)^\s*\[(\d+), (\d+)\) '([^']*)'.*<== Memory access at offset (\d+)",
    )
    .captures(log)?;
    let start: u64 = captures[1].parse().ok()?;
    let end: u64 = captures[2].parse().ok()?;
    let offset: u64 = captures[4].parse().ok()?;
    let (position, distance) = if offset < start {
        (FaultPosition::Before, start - offset)
    } else if offset < end {
        (FaultPosition::Inside, offset - start)
    } else {
        (FaultPosition::After, offset - end)
    };
    Some(FaultRegion {
        kind: FaultRegionKind::Stack,
        name: Some(bounded(&captures[3], MAX_NAME_CHARS)),
        size: end.checked_sub(start)?,
        position,
        distance,
        engine_input: false,
    })
}

fn position(words: &str) -> FaultPosition {
    match words {
        "before" | "to the left of" => FaultPosition::Before,
        "inside of" => FaultPosition::Inside,
        _ => FaultPosition::After,
    }
}

/// The stack of the faulting access: everything before the report turns to the
/// object or its history.
fn access_section(log: &str) -> &str {
    let end = ACCESS_STACK_END
        .iter()
        .filter_map(|marker| log.find(marker))
        .min()
        .unwrap_or(log.len());
    &log[..end]
}

/// The stack printed under the first line containing one of `markers`, up to
/// the next blank line.
fn section_after<'a>(log: &'a str, markers: &[&str]) -> Option<&'a str> {
    let start = markers.iter().filter_map(|marker| log.find(marker)).min()?;
    Some(paragraph(&log[start..]))
}

/// The stack of one leaked allocation: the first direct leak, since indirect
/// ones are only reachable through it, or else the first leak reported.
pub(crate) fn leak_record(log: &str) -> Option<&str> {
    let start = log
        .find("Direct leak of ")
        .or_else(|| log.find("Indirect leak of "))?;
    Some(paragraph(&log[start..]))
}

fn paragraph(text: &str) -> &str {
    text.find("\n\n").map_or(text, |end| &text[..end])
}

/// Whether the fuzzing engine, and no project or harness code, allocated the
/// object: libFuzzer copies each input to a heap buffer of its exact size.
fn allocated_by_engine(allocation: &str) -> bool {
    allocation.contains("fuzzer::Fuzzer::") && project_frames(allocation).is_empty()
}

/// The innermost symbolized frames of `stack` that are not runtime code, down
/// to and including the harness.
fn project_frames(stack: &str) -> Vec<FaultFrame> {
    let mut kept = Vec::new();
    for frame in parse_frames(stack) {
        let origin = frame_origin(&frame);
        if origin == FrameOrigin::Runtime {
            continue;
        }
        let harness = origin == FrameOrigin::Harness;
        if let (Some(file), Some(line)) = (frame.file, frame.line) {
            if line > 0 && file.chars().count() <= MAX_PATH_CHARS {
                kept.push(FaultFrame {
                    function: bounded(&frame.function, MAX_NAME_CHARS),
                    file,
                    line,
                    harness,
                });
            }
        }
        if harness || kept.len() == MAX_FRAMES {
            break;
        }
    }
    kept
}
