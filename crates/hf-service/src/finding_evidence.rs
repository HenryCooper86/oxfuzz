//! What is known about one finding, stated so a reader can check it.
//!
//! A finding's report, advisory and issue draft, and the prompts that ask a
//! model about it, all describe the same fault. This module is the one place
//! that turns the crash record into those statements: what the sanitizer
//! measured, the source lines involved, and the exact input bytes. Nothing
//! here is inferred; a model's reading of the evidence is rendered elsewhere
//! and labelled as such.

use std::fmt::Write as _;
use std::io::Read as _;
use std::path::Path;

use hf_core::crash::{
    Crash, FaultAccess, FaultFacts, FaultFrame, FaultPosition, FaultRegion, FaultRegionKind,
    FaultSite, SourceExcerpt,
};
use sha2::{Digest as _, Sha256};

use crate::report::{fenced_code_block, inline_code, ReportLanguage};

/// Input bytes shown as a hexdump.
pub const MAX_INPUT_PREVIEW_BYTES: usize = 256;

/// Largest input hashed for a preview. Crash inputs are fuzzer-sized; a larger
/// file is named without a digest rather than read in full.
const MAX_HASHED_INPUT_BYTES: u64 = 64 * 1024 * 1024;

/// Bytes shown per hexdump line.
const HEXDUMP_WIDTH: usize = 16;

/// The mount point of the staged project inside the sandbox.
const SANDBOX_ROOT: &str = "/work/";

/// The crash input as a reader sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputPreview {
    /// File name, never the host path.
    pub name: String,
    pub size: u64,
    /// Digest of the whole input; `None` for an input over 64 MiB.
    pub sha256: Option<String>,
    /// The first [`MAX_INPUT_PREVIEW_BYTES`] bytes.
    pub head: Vec<u8>,
}

impl InputPreview {
    /// Preview the input at `path`. `None` when it is missing, unreadable, or
    /// not a regular file: a symlink is never followed.
    #[must_use]
    pub fn read(path: &Path) -> Option<Self> {
        let metadata = std::fs::symlink_metadata(path).ok()?;
        if !metadata.file_type().is_file() {
            return None;
        }
        let mut file = std::fs::File::open(path).ok()?;
        let mut head = Vec::new();
        file.by_ref()
            .take(MAX_INPUT_PREVIEW_BYTES as u64)
            .read_to_end(&mut head)
            .ok()?;
        let sha256 = if metadata.len() <= MAX_HASHED_INPUT_BYTES {
            let mut rest = Vec::new();
            file.take(MAX_HASHED_INPUT_BYTES)
                .read_to_end(&mut rest)
                .ok()?;
            let mut digest = Sha256::new();
            digest.update(&head);
            digest.update(&rest);
            Some(format!("{:x}", digest.finalize()))
        } else {
            None
        };
        Some(Self {
            name: path.file_name()?.to_string_lossy().into_owned(),
            size: metadata.len(),
            sha256,
            head,
        })
    }

    /// The previewed bytes as offset, hexadecimal and printable columns.
    #[must_use]
    pub fn hexdump(&self) -> String {
        hexdump(&self.head)
    }
}

/// `bytes` as offset, hexadecimal and printable columns, without a trailing
/// newline.
#[must_use]
pub fn hexdump(bytes: &[u8]) -> String {
    let mut out = String::new();
    for (row, chunk) in bytes.chunks(HEXDUMP_WIDTH).enumerate() {
        if row > 0 {
            out.push('\n');
        }
        // Writing to a String is infallible.
        let _ = write!(out, "{:08x} ", row * HEXDUMP_WIDTH);
        for column in 0..HEXDUMP_WIDTH {
            match chunk.get(column) {
                Some(byte) => {
                    let _ = write!(out, " {byte:02x}");
                }
                None => out.push_str("   "),
            }
        }
        out.push_str("  |");
        out.extend(chunk.iter().map(|byte| match byte {
            0x20..=0x7e => char::from(*byte),
            _ => '.',
        }));
        out.push('|');
    }
    out
}

/// The sanitizer's report of the input `crash` names.
///
/// A minimized input faults at its own sizes and addresses, so its replay
/// describes it and the log of the original does not.
#[must_use]
pub fn input_log(crash: &Crash) -> Option<&str> {
    let evidence = crash.reproduction.as_ref()?;
    crash
        .minimized
        .then(|| {
            evidence
                .candidate
                .iter()
                .map(|replay| replay.log.as_str())
                .find(|log| hf_crash::looks_like_crash(log))
        })
        .flatten()
        .or(evidence.reference_log.as_deref())
}

/// The sanitizer's measurements for `crash`.
///
/// A record written before triage kept them is read from the sanitizer log its
/// reproduction evidence retained.
#[must_use]
pub fn fault_of(crash: &Crash) -> Option<FaultFacts> {
    crash
        .fault
        .clone()
        .or_else(|| hf_crash::fault_facts(input_log(crash)?))
}

/// A source path as the reader knows it: the sandbox mount point removed.
#[must_use]
pub fn project_path(file: &str) -> &str {
    file.strip_prefix(SANDBOX_ROOT).unwrap_or(file)
}

/// Where in the project `crash` faulted, as a path below the project and a
/// line: the innermost project frame of the stack kept with the finding.
///
/// This locates a finding CASR gave no crash line, which is every finding of
/// a managed-language engine. `None` for a fault in the harness, for a leak
/// (it has no faulting access), and for a finding whose stack named no
/// project line.
#[must_use]
pub fn frame_location(crash: &Crash) -> Option<(String, u32)> {
    let fault = fault_of(crash)?;
    let frame = fault.access_frames.iter().find(|frame| !frame.harness)?;
    Some((project_path(&frame.file).to_owned(), frame.line))
}

/// `file:line` of the innermost project frame that is not the harness.
fn place(frame: &FaultFrame) -> String {
    format!("{}:{}", project_path(&frame.file), frame.line)
}

/// State what the sanitizer measured, in sentences.
///
/// Each clause restates one printed value. The reported address is the first
/// invalid one, which for a bulk operation such as `memset` is not where the
/// operation started, so the text never claims an overflow length.
#[must_use]
pub fn fault_statement(fault: &FaultFacts, language: ReportLanguage) -> String {
    let mut sentences = vec![operation_sentence(fault, language)];
    if let Some(region) = &fault.region {
        sentences.push(region_sentence(region, language));
        if region.engine_input {
            sentences.push(
                match language {
                    ReportLanguage::En => {
                        "That block is the fuzzer's own copy of the input, so the code went \
                         beyond the data it was given."
                    }
                    ReportLanguage::Zh => {
                        "该内存块是模糊测试引擎为输入创建的副本，说明代码越过了所给数据的范围。"
                    }
                }
                .to_owned(),
            );
        }
    } else if fault.near_null {
        sentences.push(
            match language {
                ReportLanguage::En => {
                    "The address is in the zero page, which is what a null pointer plus a small \
                     offset produces."
                }
                ReportLanguage::Zh => "该地址位于零页，通常由空指针加上较小偏移量产生。",
            }
            .to_owned(),
        );
    }
    if let Some(frame) = fault.allocation_frames.first() {
        sentences.push(history_sentence(frame, FaultSite::Allocation, language));
    }
    if let Some(frame) = fault.free_frames.first() {
        sentences.push(history_sentence(frame, FaultSite::Free, language));
    }
    if let Some(detail) = &fault.detail {
        sentences.push(match language {
            ReportLanguage::En => format!("The sanitizer's explanation: {}.", inline_code(detail)),
            ReportLanguage::Zh => format!("检测器给出的说明：{}。", inline_code(detail)),
        });
    }
    match language {
        ReportLanguage::En => sentences.join(" "),
        ReportLanguage::Zh => sentences.concat(),
    }
}

fn operation_sentence(fault: &FaultFacts, language: ReportLanguage) -> String {
    let class = inline_code(&fault.class);
    let place = fault.access_frames.first().map(|frame| {
        (
            inline_code(&frame.function),
            inline_code(&place(frame)),
            frame.harness,
        )
    });
    match language {
        ReportLanguage::En => {
            let operation = match (fault.access, fault.access_size) {
                (Some(access), Some(size)) => {
                    let verb = match access {
                        FaultAccess::Read => "read",
                        FaultAccess::Write => "write",
                    };
                    format!("{class}: a {verb} of {}", plural(size, "byte"))
                }
                (Some(FaultAccess::Read), None) => format!("{class} on a read"),
                (Some(FaultAccess::Write), None) => format!("{class} on a write"),
                (None, _) => class,
            };
            match place {
                Some((function, place, false)) => format!("{operation} in {function} at {place}."),
                Some((function, place, true)) => {
                    format!("{operation} in the fuzz harness, {function} at {place}.")
                }
                None => format!("{operation}."),
            }
        }
        ReportLanguage::Zh => {
            let operation = match (fault.access, fault.access_size) {
                (Some(FaultAccess::Read), Some(size)) => format!("{class}：读取 {size} 字节"),
                (Some(FaultAccess::Write), Some(size)) => format!("{class}：写入 {size} 字节"),
                (Some(FaultAccess::Read), None) => format!("{class}：读操作"),
                (Some(FaultAccess::Write), None) => format!("{class}：写操作"),
                (None, _) => class,
            };
            match place {
                Some((function, place, false)) => {
                    format!("{operation}，位于 {function}（{place}）。")
                }
                Some((function, place, true)) => {
                    format!("{operation}，位于测试驱动 {function}（{place}）。")
                }
                None => format!("{operation}。"),
            }
        }
    }
}

fn region_sentence(region: &FaultRegion, language: ReportLanguage) -> String {
    let name = region.name.as_deref().map(inline_code);
    match language {
        ReportLanguage::En => {
            let kind = match region.kind {
                FaultRegionKind::Heap => "heap block",
                FaultRegionKind::Stack => "stack variable",
                FaultRegionKind::Global => "global variable",
            };
            let object = match name {
                Some(name) => format!("the {kind} {name} of {}", plural(region.size, "byte")),
                None => format!("a {kind} of {}", plural(region.size, "byte")),
            };
            let relation = match (region.position, region.distance) {
                (FaultPosition::After, 0) => format!("directly after the end of {object}"),
                (FaultPosition::After, n) => {
                    format!("{} after the end of {object}", plural(n, "byte"))
                }
                (FaultPosition::Before, n) => {
                    format!("{} before the start of {object}", plural(n, "byte"))
                }
                (FaultPosition::Inside, n) => format!("{} into {object}", plural(n, "byte")),
            };
            format!("The first invalid address is {relation}.")
        }
        ReportLanguage::Zh => {
            let kind = match region.kind {
                FaultRegionKind::Heap => "堆内存块",
                FaultRegionKind::Stack => "栈变量",
                FaultRegionKind::Global => "全局变量",
            };
            let name = name.unwrap_or_default();
            let object = format!("{} 字节的{kind}{name}", region.size);
            match (region.position, region.distance) {
                (FaultPosition::After, 0) => format!("首个无效地址紧接在 {object}末尾之后。"),
                (FaultPosition::After, n) => {
                    format!("首个无效地址位于 {object}末尾之后 {n} 字节处。")
                }
                (FaultPosition::Before, n) => {
                    format!("首个无效地址位于 {object}起始之前 {n} 字节处。")
                }
                (FaultPosition::Inside, n) => {
                    format!("首个无效地址位于 {object}内偏移 {n} 字节处。")
                }
            }
        }
    }
}

fn history_sentence(frame: &FaultFrame, site: FaultSite, language: ReportLanguage) -> String {
    let function = inline_code(&frame.function);
    let place = inline_code(&place(frame));
    match (language, site) {
        (ReportLanguage::En, FaultSite::Free) => {
            format!("The memory was freed in {function} at {place}.")
        }
        (ReportLanguage::En, _) => format!("The memory was allocated in {function} at {place}."),
        (ReportLanguage::Zh, FaultSite::Free) => {
            format!("该内存在 {function}（{place}）中释放。")
        }
        (ReportLanguage::Zh, _) => format!("该内存在 {function}（{place}）中分配。"),
    }
}

fn plural(count: u64, unit: &str) -> String {
    if count == 1 {
        format!("1 {unit}")
    } else {
        format!("{count} {unit}s")
    }
}

/// The excerpt with line numbers, the faulting line marked `>`.
#[must_use]
pub fn numbered_excerpt(excerpt: &SourceExcerpt) -> String {
    let mut out = String::new();
    for (number, line) in (excerpt.first_line..).zip(excerpt.text.lines()) {
        if !out.is_empty() {
            out.push('\n');
        }
        let mark = if number == excerpt.line { '>' } else { ' ' };
        let _ = write!(out, "{mark} {number:>5} | {line}");
    }
    out
}

fn excerpt_caption(excerpt: &SourceExcerpt, language: ReportLanguage) -> String {
    let place = inline_code(&format!("{}:{}", excerpt.file, excerpt.line));
    let function = excerpt.function.as_deref().map(inline_code);
    match language {
        ReportLanguage::En => {
            let what = match excerpt.site {
                FaultSite::Access => "The faulting line",
                FaultSite::Allocation => "Where the memory was allocated",
                FaultSite::Free => "Where the memory was freed",
            };
            function.map_or_else(
                || format!("{what}, {place}:"),
                |function| format!("{what}, {place} in {function}:"),
            )
        }
        ReportLanguage::Zh => {
            let what = match excerpt.site {
                FaultSite::Access => "出错代码行",
                FaultSite::Allocation => "内存分配位置",
                FaultSite::Free => "内存释放位置",
            };
            function.map_or_else(
                || format!("{what}，{place}："),
                |function| format!("{what}，{place}，函数 {function}："),
            )
        }
    }
}

/// Render the checkable evidence of one finding: the fault statement, the
/// source excerpts, and the input. Empty when none of them is known.
#[must_use]
pub fn render_evidence(
    crash: &Crash,
    input: Option<&InputPreview>,
    language: ReportLanguage,
) -> String {
    let mut md = String::new();
    if let Some(fault) = fault_of(crash) {
        let heading = match language {
            ReportLanguage::En => "What happened.",
            ReportLanguage::Zh => "故障描述。",
        };
        let _ = writeln!(md, "**{heading}** {}\n", fault_statement(&fault, language));
    }
    for excerpt in &crash.source_excerpts {
        let _ = writeln!(md, "{}\n", excerpt_caption(excerpt, language));
        let _ = writeln!(
            md,
            "{}\n",
            fenced_code_block("", &numbered_excerpt(excerpt))
        );
    }
    if let Some(input) = input {
        let _ = writeln!(md, "{}\n", input_caption(input, language));
        if !input.head.is_empty() {
            let _ = writeln!(md, "{}\n", fenced_code_block("", &input.hexdump()));
        }
    }
    md
}

fn input_caption(input: &InputPreview, language: ReportLanguage) -> String {
    let name = inline_code(&input.name);
    let shown = input.head.len();
    let partial = input.size > shown as u64;
    match language {
        ReportLanguage::En => {
            let mut caption = format!("The input, {name}, {}", plural(input.size, "byte"));
            if let Some(sha256) = &input.sha256 {
                let _ = write!(caption, ", SHA-256 `{sha256}`");
            }
            if partial {
                let _ = write!(caption, ". The first {shown} bytes");
            }
            caption.push(if input.head.is_empty() { '.' } else { ':' });
            caption
        }
        ReportLanguage::Zh => {
            let mut caption = format!("输入 {name}，{} 字节", input.size);
            if let Some(sha256) = &input.sha256 {
                let _ = write!(caption, "，SHA-256 `{sha256}`");
            }
            if partial {
                let _ = write!(caption, "。前 {shown} 字节");
            }
            caption.push(if input.head.is_empty() { '。' } else { '：' });
            caption
        }
    }
}

#[cfg(test)]
#[path = "finding_evidence_tests.rs"]
mod tests;
