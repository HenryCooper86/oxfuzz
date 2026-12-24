//! Harness generator: draft -> compile -> smoke fuzz.

use std::path::{Path, PathBuf};

use hf_core::build::BuildContext;
use hf_core::engine::EngineKind;
use hf_core::error::ClassifiedError;
use hf_core::harness::{BuildCommand, Harness, HarnessDraft, HarnessStatus, SmokeRunSummary};
use hf_core::provider::{ChatRequest, LlmProvider};
use hf_core::runtime::{LineSink, RuntimeAdapter};

use crate::project_sources::{sh_quote, ProjectLinkInputs};
use hf_core::target::{TargetCandidate, TargetLanguage};
use hf_core::types::Message;
use hf_prompt::{
    render_harness_prompt_with_examples, render_harness_refine_prompt,
    render_harness_repair_prompt, RelatedContext,
};

/// The canonical persistent-mode skeleton a draft prompt embeds, with
/// placeholders where the model fills the target's includes, declaration, and
/// call. Rendered by [`crate::persistent::render_harness_source`] so prompt
/// guidance and the no-model heuristic draft share one structure.
fn persistent_prompt_skeleton(target: &TargetCandidate) -> String {
    let location = format!(
        "{}:{}",
        target.location.file.display(),
        target.location.line
    );
    crate::persistent::render_harness_source(&crate::persistent::PersistentHarnessParts {
        symbol: &target.symbol,
        location: &location,
        signature: target.signature.as_deref(),
        includes: "/* the target's headers here */",
        forward_decl: "/* the target's forward declaration here, when no header declares it */",
        body: "    /* call the target with (data, size) here */",
    })
}

/// One LLM draft attempt: send the prompt, extract the fenced source, record
/// the build command the produced source requires. The build command derives
/// from the answer's actual shape ([`build_command_for_source`]), so a model
/// answer in a different shape than the prompt asked for still records the
/// command that would build it.
async fn complete_draft(
    target: &TargetCandidate,
    engine: EngineKind,
    prompt: String,
    evidence: &str,
    sanitizer: hf_core::target::Sanitizer,
    llm: Box<dyn LlmProvider>,
) -> Result<HarnessDraft, ClassifiedError> {
    let messages = vec![Message::user(prompt)];
    let req = ChatRequest::from_messages(messages);
    let resp = llm.chat_completion(&req).await?;
    let source = extract_code_block(resp.text()).ok_or_else(|| {
        ClassifiedError::Harness("LLM response contained no fenced code block".to_owned())
    })?;
    let source = declare_target_if_missing(target, engine, source, evidence, llm.as_ref()).await;
    Ok(HarnessDraft {
        target_id: target.id,
        engine,
        build_cmd: build_command_for_source(
            engine,
            target.language,
            &format!("fuzz_{}", target.symbol),
            sanitizer,
            &source,
        )?,
        source,
        rationale: String::new(),
        generator: hf_core::harness::DraftGenerator::Llm,
    })
}

/// Whether a C draft calls the target without any declaration in scope.
///
/// The compiler rejects such a draft ("call to undeclared function"), and the
/// step-by-step harness flow compiles exactly the source the person reviewed,
/// with no repair loop. A project header include may declare the target, so
/// any quoted include counts as a declaration.
fn target_call_lacks_declaration(source: &str, target: &TargetCandidate) -> bool {
    if target.language != TargetLanguage::C {
        return false;
    }
    let includes_project_header = source
        .lines()
        .map(str::trim_start)
        .any(|line| line.starts_with("#include") && line.contains('"'));
    if includes_project_header {
        return false;
    }
    let Some(entry) = source.find("LLVMFuzzerTestOneInput") else {
        return false;
    };
    let (before, after) = source.split_at(entry);
    contains_identifier(after, &target.symbol) && !contains_identifier(before, &target.symbol)
}

/// Whether `text` contains `name` as a whole C identifier.
fn contains_identifier(text: &str, name: &str) -> bool {
    let is_ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    text.match_indices(name).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + name.len()..].chars().next();
        !before.is_some_and(is_ident) && !after.is_some_and(is_ident)
    })
}

/// One corrective pass for a draft that calls the target undeclared.
///
/// The correction is kept only when it still calls the target and now
/// declares it; anything else leaves the original draft, whose compile error
/// then says what is wrong.
async fn declare_target_if_missing(
    target: &TargetCandidate,
    engine: EngineKind,
    source: String,
    evidence: &str,
    llm: &dyn LlmProvider,
) -> String {
    if !target_call_lacks_declaration(&source, target) {
        return source;
    }
    let diagnostics = format!(
        "harness.c: error: call to undeclared function '{symbol}'; ISO C99 and later do not \
         support implicit function declarations. Declare '{symbol}' before \
         LLVMFuzzerTestOneInput with the exact prototype from the target source, or include \
         the project header that declares it.",
        symbol = target.symbol
    );
    let prompt = format!(
        "{}{evidence}",
        render_harness_repair_prompt(target, engine, &source, &diagnostics)
    );
    let request = ChatRequest::from_messages(vec![Message::user(prompt)]);
    // Swallowed: a failed correction call leaves the original draft, and the
    // compile step then reports the undeclared call itself.
    let corrected = llm
        .chat_completion(&request)
        .await
        .ok()
        .and_then(|response| extract_code_block(response.text()));
    match corrected {
        Some(corrected)
            if contains_identifier(&corrected, &target.symbol)
                && !target_call_lacks_declaration(&corrected, target) =>
        {
            corrected
        }
        _ => source,
    }
}

/// Maximum characters of build diagnostics to feed back into a repair prompt.
/// Compiler output can be huge; the first errors are the actionable ones and a
/// bounded slice keeps the prompt inside the model's context budget.
pub const MAX_REPAIR_DIAGNOSTICS_CHARS: usize = 4000;

/// The project evidence a repair or refinement carries over from the draft:
/// how the project builds, the target's definition, its declaring header, and
/// its callers.
///
/// Without it a repair knows less than the draft it corrects and can only guess
/// at a header or a type. Retrieved snippets and accepted examples are left
/// out: the source under revision already settles the form of the harness.
fn revision_context(target: &TargetCandidate, context: &HarnessDraftContext<'_>) -> String {
    let mut out = String::new();
    if let Some(build) = context.build {
        let section = hf_prompt::render_build_context_section(build, &target.project_root);
        if !section.is_empty() {
            out.push_str("\n\n");
            out.push_str(&section);
        }
    }
    for section in [context.analysis, context.target_source]
        .into_iter()
        .flatten()
    {
        out.push_str(section);
    }
    out
}

/// Re-draft a harness that failed to build, given the failing source and the
/// compiler/smoke diagnostics. This is one repair step; the caller decides how
/// many attempts to make.
///
/// `diagnostics` is summarized by [`summarize_diagnostics`] (distinct
/// diagnostic lines first, then a bounded head-truncation fallback) so an
/// enormous compiler dump does not blow the context window.
///
/// # Errors
/// Returns `ClassifiedError` if the LLM call fails or the response contains no
/// fenced code block.
pub async fn repair(
    target: &TargetCandidate,
    engine: EngineKind,
    failing_source: &str,
    diagnostics: &str,
    context: &HarnessDraftContext<'_>,
    sanitizer: hf_core::target::Sanitizer,
    llm: Box<dyn LlmProvider>,
) -> Result<HarnessDraft, ClassifiedError> {
    let diagnostics = summarize_diagnostics(diagnostics);
    // A persistent-structured source is repaired toward the persistent
    // contract: the stock prompt's entry-point rule would contradict the
    // custom main the source carries.
    let mut prompt = if crate::persistent::is_persistent_source(failing_source) {
        hf_prompt::render_persistent_harness_repair_prompt(
            target,
            failing_source,
            &diagnostics,
            &persistent_prompt_skeleton(target),
        )
    } else {
        render_harness_repair_prompt(target, engine, failing_source, &diagnostics)
    };
    prompt.push_str(&revision_context(target, context));
    let messages = vec![Message::user(prompt)];
    let req = ChatRequest::from_messages(messages);
    let resp = llm.chat_completion(&req).await?;
    let source = extract_code_block(resp.text()).ok_or_else(|| {
        ClassifiedError::Harness("repair response contained no fenced code block".to_owned())
    })?;
    Ok(HarnessDraft {
        target_id: target.id,
        engine,
        build_cmd: build_command_for_source(
            engine,
            target.language,
            &format!("fuzz_{}", target.symbol),
            sanitizer,
            &source,
        )?,
        source,
        rationale: "repair".to_owned(),
        generator: hf_core::harness::DraftGenerator::Llm,
    })
}

/// Render the request that asks for a harness repair from a retained finding.
/// The caller retains the exact text before dispatching it.
#[must_use]
pub fn render_finding_repair_request(
    target: &TargetCandidate,
    engine: EngineKind,
    failing_source: &str,
    evidence: &hf_prompt::FindingRepairEvidence<'_>,
) -> String {
    let base = if crate::persistent::is_persistent_source(failing_source) {
        hf_prompt::render_persistent_harness_prompt(target, &persistent_prompt_skeleton(target))
    } else {
        hf_prompt::render_harness_prompt(target, engine)
    };
    format!(
        "{base}{}",
        hf_prompt::render_finding_repair_section(failing_source, evidence)
    )
}

/// The harness source in a repair response, when it has a fenced code block.
#[must_use]
pub fn repaired_source_from_response(response: &str) -> Option<String> {
    extract_code_block(response)
}

/// Whether C-family `source` calls `symbol` inside a function body.
///
/// Comments and literals are ignored, and a file-scope prototype does not
/// count. This is a guard against a repair that stops exercising the target,
/// not a proof that it does: review and smoke qualification still apply.
#[must_use]
pub fn source_calls_symbol(source: &str, symbol: &str) -> bool {
    let name = symbol.rsplit("::").next().unwrap_or(symbol);
    if name.is_empty() {
        return false;
    }
    let code = code_without_comments_or_literals(source);
    let mut depth = 0usize;
    let mut scanned = 0;
    code.match_indices(name).any(|(at, _)| {
        for byte in &code.as_bytes()[scanned..at] {
            match byte {
                b'{' => depth += 1,
                b'}' => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
        scanned = at;
        let separate = !code[..at]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_alphanumeric() || c == '_');
        let called = code[at + name.len()..].trim_start().starts_with('(');
        depth > 0 && separate && called
    })
}

/// Whether C-family `source` defines `symbol` as a function body or a macro.
///
/// A harness that carries its own copy of the target compiles and runs while no
/// longer testing the project's code, and [`source_calls_symbol`] cannot tell
/// the copy from the real function.
#[must_use]
pub fn source_defines_symbol(source: &str, symbol: &str) -> bool {
    let name = symbol.rsplit("::").next().unwrap_or(symbol);
    if name.is_empty() {
        return false;
    }
    let code = code_without_comments_or_literals(source);
    let is_identifier = |c: char| c.is_alphanumeric() || c == '_';
    let defines_macro = code.lines().any(|line| {
        line.trim_start()
            .strip_prefix('#')
            .map(str::trim_start)
            .and_then(|directive| directive.strip_prefix("define"))
            .filter(|rest| rest.starts_with(char::is_whitespace))
            .is_some_and(|rest| {
                let rest = rest.trim_start();
                rest.split(|c| !is_identifier(c)).next() == Some(name)
            })
    });
    defines_macro
        || code.match_indices(name).any(|(at, _)| {
            !code[..at].chars().next_back().is_some_and(is_identifier)
                && text_after_parameter_list(&code[at + name.len()..])
                    .is_some_and(|rest| skip_function_qualifiers(rest).starts_with('{'))
        })
}

/// The text after the balanced parameter list that opens `text`.
fn text_after_parameter_list(text: &str) -> Option<&str> {
    let text = text.trim_start();
    if !text.starts_with('(') {
        return None;
    }
    let mut depth = 0usize;
    for (index, byte) in text.bytes().enumerate() {
        match byte {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&text[index + 1..]);
                }
            }
            _ => {}
        }
    }
    None
}

/// `text` without the qualifiers that may separate a parameter list from a body.
fn skip_function_qualifiers(mut text: &str) -> &str {
    loop {
        text = text.trim_start();
        let Some(rest) = ["const", "noexcept", "override", "final", "volatile"]
            .iter()
            .find_map(|qualifier| text.strip_prefix(qualifier))
            .filter(|rest| !rest.starts_with(|c: char| c.is_alphanumeric() || c == '_'))
        else {
            return text;
        };
        text = rest;
    }
}

/// `source` with comments and string or character literals blanked, keeping
/// every byte offset. Only ASCII delimiters are matched, so a multi-byte
/// character is never split.
fn code_without_comments_or_literals(source: &str) -> String {
    #[derive(PartialEq)]
    enum State {
        Code,
        Line,
        Block,
        Text(u8),
    }
    let bytes = source.as_bytes();
    let mut out = bytes.to_vec();
    let mut state = State::Code;
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        let next = bytes.get(index + 1).copied();
        let mut width = 1;
        let mut blank = state != State::Code;
        match state {
            State::Code => match (byte, next) {
                (b'/', Some(b'/')) => (state, width, blank) = (State::Line, 2, true),
                (b'/', Some(b'*')) => (state, width, blank) = (State::Block, 2, true),
                (b'"' | b'\'', _) => (state, blank) = (State::Text(byte), true),
                _ => {}
            },
            State::Line if byte == b'\n' => {
                state = State::Code;
                blank = false;
            }
            State::Block if byte == b'*' && next == Some(b'/') => {
                state = State::Code;
                width = 2;
            }
            State::Text(_) if byte == b'\\' => width = 2,
            State::Text(quote) if byte == quote => state = State::Code,
            _ => {}
        }
        if blank {
            for slot in out.iter_mut().skip(index).take(width) {
                if slot.is_ascii() {
                    *slot = b' ';
                }
            }
        }
        index += width;
    }
    String::from_utf8(out).unwrap_or_else(|_| source.to_owned())
}

/// Re-draft a harness that runs but has left `uncovered` reachable functions
/// unexercised, asking the LLM to reshape the input handling so the fuzzer can
/// drive into them. One refinement step; the caller loops on coverage feedback.
///
/// # Errors
/// Returns `ClassifiedError` if the LLM call fails or the response contains no
/// fenced code block.
pub async fn refine(
    target: &TargetCandidate,
    engine: EngineKind,
    current_source: &str,
    uncovered: &[String],
    context: &HarnessDraftContext<'_>,
    sanitizer: hf_core::target::Sanitizer,
    llm: Box<dyn LlmProvider>,
) -> Result<HarnessDraft, ClassifiedError> {
    // Same shape rule as repair: a persistent harness is refined toward the
    // persistent contract, never back to the stock driver entry point.
    let mut prompt = if crate::persistent::is_persistent_source(current_source) {
        hf_prompt::render_persistent_harness_refine_prompt(
            target,
            current_source,
            uncovered,
            &persistent_prompt_skeleton(target),
        )
    } else {
        render_harness_refine_prompt(target, engine, current_source, uncovered)
    };
    prompt.push_str(&revision_context(target, context));
    let req = ChatRequest::from_messages(vec![Message::user(prompt)]);
    let resp = llm.chat_completion(&req).await?;
    let source = extract_code_block(resp.text()).ok_or_else(|| {
        ClassifiedError::Harness("refine response contained no fenced code block".to_owned())
    })?;
    Ok(HarnessDraft {
        target_id: target.id,
        engine,
        build_cmd: build_command_for_source(
            engine,
            target.language,
            &format!("fuzz_{}", target.symbol),
            sanitizer,
            &source,
        )?,
        source,
        rationale: "refine".to_owned(),
        generator: hf_core::harness::DraftGenerator::Llm,
    })
}

/// Parse an LLM seed response into raw seed byte strings. The model is asked
/// for a JSON array of hex strings; each element is hex-decoded, falling back
/// to the element's UTF-8 bytes when it is not valid hex. At most `max`
/// non-empty seeds are returned. This is the crate's parsing seam: the
/// service renders the prompt, dispatches it, and hands the raw reply here.
pub fn parse_seed_array(text: &str, max: usize) -> Vec<Vec<u8>> {
    let Some(start) = text.find('[') else {
        return Vec::new();
    };
    let mut iter = serde_json::Deserializer::from_str(&text[start..]).into_iter::<Vec<String>>();
    let Some(Ok(items)) = iter.next() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items {
        let decoded = decode_hex(&item).unwrap_or_else(|| item.into_bytes());
        if !decoded.is_empty() {
            out.push(decoded);
        }
        if out.len() >= max {
            break;
        }
    }
    out
}

/// Decode an even-length ASCII-hex string to bytes, or `None` if it is not
/// valid hex.
fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.is_empty() || !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    let mut i = 0;
    while i + 1 < bytes.len() {
        out.push(hex_nibble(bytes[i]) * 16 + hex_nibble(bytes[i + 1]));
        i += 2;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0,
    }
}

/// Truncate build diagnostics to the repair-prompt budget, keeping the head
/// (where the first, most actionable compiler errors appear).
fn truncate_diagnostics(diagnostics: &str) -> &str {
    if diagnostics.len() <= MAX_REPAIR_DIAGNOSTICS_CHARS {
        return diagnostics;
    }
    // Cut on a char boundary at or below the limit.
    let mut end = MAX_REPAIR_DIAGNOSTICS_CHARS;
    while end > 0 && !diagnostics.is_char_boundary(end) {
        end -= 1;
    }
    &diagnostics[..end]
}

/// Maximum distinct diagnostic lines a repair prompt carries. Beyond this the
/// model is re-reading variations of the same defect, not new information.
pub const MAX_DISTINCT_DIAGNOSTIC_LINES: usize = 20;

/// Summarize compiler diagnostics for a repair prompt.
///
/// Compilers emit the actionable content as distinct diagnostic lines --
/// clang/GCC `path:line:col: error: ...`, rustc `error[E0308]: ...` plus its
/// `--> path:line:col` location -- wrapped in build noise and repeated
/// macro-expansion backtraces. Head-truncating the raw log can spend the whole
/// budget on noise before the first error, or lose later distinct errors to
/// repetition. This keeps the distinct diagnostic lines in emission order,
/// bounded to [`MAX_DISTINCT_DIAGNOSTIC_LINES`] entries and
/// [`MAX_REPAIR_DIAGNOSTICS_CHARS`] characters, and names how many lines were
/// elided so the model knows the list is not exhaustive.
///
/// Output with no diagnostic-shaped line degrades to a bounded head
/// truncation: an unknown tool's output still reaches the prompt, just
/// unfiltered.
#[must_use]
pub fn summarize_diagnostics(diagnostics: &str) -> String {
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let mut kept: Vec<&str> = Vec::new();
    for line in diagnostics.lines() {
        if is_diagnostic_line(line) && seen.insert(line) {
            kept.push(line);
        }
    }
    if kept.is_empty() {
        return truncate_diagnostics(diagnostics).to_owned();
    }
    let elided = kept.len().saturating_sub(MAX_DISTINCT_DIAGNOSTIC_LINES);
    kept.truncate(MAX_DISTINCT_DIAGNOSTIC_LINES);
    let mut summary = kept.join("\n");
    if elided > 0 {
        summary = format!("{summary}\n... and {elided} more diagnostic lines (elided)");
    }
    if summary.len() > MAX_REPAIR_DIAGNOSTICS_CHARS {
        let mut end = MAX_REPAIR_DIAGNOSTICS_CHARS;
        while end > 0 && !summary.is_char_boundary(end) {
            end -= 1;
        }
        summary.truncate(end);
    }
    summary
}

/// Whether a line is a compiler diagnostic.
///
/// Matches the clang/GCC family (`path:line:col: severity: message`, also
/// MSVC's `file(line,col): error ...`) and the rustc family (`error: ...`,
/// `error[E0308]: ...`, `warning: ...`, and the `--> path:line:col` location
/// line that follows a rustc header).
fn is_diagnostic_line(line: &str) -> bool {
    if line.contains(": error:") || line.contains(": warning:") || line.contains(": fatal error:") {
        return true;
    }
    let trimmed = line.trim_start();
    if trimmed.starts_with("-->") {
        return true;
    }
    for prefix in ["error", "warning"] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            return rest.starts_with(": ") || rest.starts_with('[');
        }
    }
    false
}

/// A build that ran in the sandbox but returned a non-zero exit code. Carries
/// the diagnostics a repair step needs; distinct from an infrastructure error
/// (Docker unavailable, write failure), which surfaces as `ClassifiedError`.
#[derive(Debug, Clone)]
pub struct CompileFailure {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl CompileFailure {
    /// The combined stdout+stderr, the signal a repair prompt is built from.
    #[must_use]
    pub fn diagnostics(&self) -> String {
        if self.stdout.trim().is_empty() {
            self.stderr.clone()
        } else {
            format!("{}\n{}", self.stdout, self.stderr)
        }
    }
}

/// The result of a compile attempt: either a compiled harness or a structured
/// build failure. Only infrastructure problems return `Err`.
#[derive(Debug)]
pub enum CompileResult {
    Ok(Box<Harness>),
    Failed(CompileFailure),
}

/// Compile with explicit sandbox options, including an immutable image selection.
///
/// # Errors
/// Returns compilation or runtime errors.
pub async fn compile_with_options(
    harness: Harness,
    rt: &dyn RuntimeAdapter,
    workspace: &Path,
    options: &hf_core::runtime::SandboxOptions,
) -> Result<Harness, ClassifiedError> {
    match try_compile_with_options(harness, rt, workspace, options).await? {
        CompileResult::Ok(h) => Ok(*h),
        CompileResult::Failed(f) => Err(ClassifiedError::Harness(format!(
            "compile failed (exit {}): {}",
            f.exit_code, f.stderr
        ))),
    }
}

/// Compile one attempt using the supplied sandbox options for either language path.
///
/// # Errors
/// Returns source staging or runtime errors; compiler failures retain diagnostics.
pub async fn try_compile_with_options(
    harness: Harness,
    rt: &dyn RuntimeAdapter,
    workspace: &Path,
    options: &hf_core::runtime::SandboxOptions,
) -> Result<CompileResult, ClassifiedError> {
    try_compile_inner(harness, rt, workspace, options, None).await
}

/// [`try_compile_with_options`], delivering each line the harness compiler
/// prints to `on_line` as it arrives, for live build progress. The `CmpLog`
/// companion and managed-mutator builds that follow are not streamed.
///
/// # Errors
/// As [`try_compile_with_options`].
pub async fn try_compile_with_options_streaming(
    harness: Harness,
    rt: &dyn RuntimeAdapter,
    workspace: &Path,
    options: &hf_core::runtime::SandboxOptions,
    on_line: &LineSink<'_>,
) -> Result<CompileResult, ClassifiedError> {
    try_compile_inner(harness, rt, workspace, options, Some(on_line)).await
}

async fn try_compile_inner(
    mut harness: Harness,
    rt: &dyn RuntimeAdapter,
    workspace: &Path,
    options: &hf_core::runtime::SandboxOptions,
    on_line: Option<&LineSink<'_>>,
) -> Result<CompileResult, ClassifiedError> {
    crate::managed_mutator::validate_build(&harness, options)?;
    // The companion record is constructed only for AFL++ C/C++ harnesses; the
    // compile operation refuses anything else rather than silently dropping or
    // honoring a misplaced one (Engineering Protocol 2.19). The language arm
    // matters because the Rust path below is engine-agnostic: a Rust harness
    // carrying a companion record would otherwise lose it in the cargo-fuzz
    // build.
    if harness.cmplog.is_some()
        && (harness.engine != EngineKind::AflPlusPlus
            || !matches!(harness.language, TargetLanguage::C | TargetLanguage::Cpp))
    {
        return Err(ClassifiedError::Harness(format!(
            "a CmpLog companion build applies only to afl++ C/C++ harnesses, not '{}' {:?}",
            harness.engine.as_str(),
            harness.language
        )));
    }
    // An AFL++ persistent-mode source (one carrying __AFL_LOOP/__AFL_FUZZ_INIT)
    // owns `main` and the forkserver loop. It compiles only one way: afl++
    // engine, no libFuzzer driver -- `__AFL_FUZZ_INIT()` and the driver both
    // define `__afl_sharedmem_fuzzing` strongly, so a driver link is a certain
    // duplicate-symbol failure, and another engine's driver cannot serve the
    // custom loop at all. Fail here, naming the fix, rather than handing the
    // linker error to the repair loop (Engineering Protocol 2.19).
    if matches!(harness.language, TargetLanguage::C | TargetLanguage::Cpp)
        && crate::persistent::is_persistent_source(&harness.source)
    {
        if harness.engine != EngineKind::AflPlusPlus {
            return Err(ClassifiedError::Harness(format!(
                "an AFL++ persistent-mode harness (carrying __AFL_LOOP/__AFL_FUZZ_INIT) builds \
                 only for the afl++ engine, not '{}'",
                harness.engine.as_str()
            )));
        }
        if harness
            .build_cmd
            .args
            .iter()
            .any(|arg| arg == "-fsanitize=fuzzer")
        {
            return Err(ClassifiedError::Harness(
                "an AFL++ persistent-mode harness links no libFuzzer driver (it owns `main`); \
                 derive the build with hf_harness::build_command_for_source so \
                 -fsanitize=fuzzer is dropped"
                    .to_owned(),
            ));
        }
    }
    // Rust fuzz targets take the cargo-fuzz path (project scaffold + `cargo fuzz
    // build`) rather than the single-file compile below, which assumes a C-style
    // `compiler args source -o output` invocation.
    if harness.language == TargetLanguage::Rust {
        return try_compile_cargo_fuzz(harness, rt, workspace, options).await;
    }
    // Go fuzz tests take the `go test -c` path: the harness is a test file
    // beside the staged package, compiled without running any test.
    if harness.language == TargetLanguage::Go {
        return try_compile_go_test(harness, rt, workspace, options).await;
    }
    // A Python harness is not compiled: it is parsed, together with the
    // selected module, and installed as an executable script.
    if harness.language == TargetLanguage::Python {
        return try_check_python_script(harness, rt, workspace, options).await;
    }
    // A Java harness is one class compiled with the staged project sources
    // into a self-starting jar.
    if harness.language == TargetLanguage::Java {
        return try_compile_java_class(harness, rt, workspace, options).await;
    }
    // A JavaScript harness is not compiled either: Node.js parses it and the
    // selected module, and it is installed as an executable file.
    if harness.language == TargetLanguage::JavaScript {
        return try_check_javascript_module(harness, rt, workspace, options).await;
    }
    // Write the harness source to the host workspace (the Docker mount
    // makes it visible inside the container at container_workspace). Use a
    // language-appropriate filename so the compiler treats it correctly
    // (e.g. C++ harnesses must not be compiled as C).
    let source_name = source_filename(harness.language);
    let src_path = workspace.join(source_name);
    rt.write_file(&src_path, &harness.source).await?;

    // Build the compile command using container-internal paths.
    // The DockerRuntime mounts `workspace` at `/work`, so all file
    // references must use `/work/...` paths.
    // Use bash -c to compile to /tmp (some Docker volumes don't support
    // direct linker output) then copy to /work in a single container.
    //
    // Use the engine-correct compiler/args computed by `build_command`
    // (`afl-clang-fast` for AFL++, `hfuzz-cc` for honggfuzz, ...): compiling
    // with a literal `clang` would silently drop the engine's instrumentation.
    let container_ws = "/work";
    let output_name = harness
        .build_cmd
        .output
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();
    // `source_name`/`output_name` derive from the (user-influenced) target
    // symbol and are interpolated into a `bash -c` script, so shell-quote them.
    // The `/work` prefix and compiler/args are values we control.
    let script = compile_script(
        &harness.build_cmd.compiler,
        &harness.build_cmd.args,
        &harness.build_cmd.extra_flags,
        container_ws,
        source_name,
        &output_name,
        &ProjectLinkInputs::collect(workspace, &[source_name]),
    );
    let cmd = vec!["bash".to_owned(), "-c".to_owned(), script];
    let limits = hf_core::runtime::ResourceLimits {
        max_mem_mb: 4096,
        max_cpus: 2,
        max_duration_secs: 120,
        env: std::collections::HashMap::new(),
        ptrace: false,
    };
    let result = match on_line {
        Some(on_line) => {
            // Nothing cancels a harness compile; the token only satisfies the
            // streaming call.
            let never_cancelled = tokio_util::sync::CancellationToken::new();
            rt.run_command_streaming_opts(
                &cmd,
                workspace,
                &limits,
                options,
                &never_cancelled,
                on_line,
            )
            .await?
        }
        None => {
            rt.run_command_opts(&cmd, workspace, &limits, options)
                .await?
        }
    }
    .require_completed("harness compile")?;
    if result.exit_code != 0 {
        return Ok(CompileResult::Failed(CompileFailure {
            exit_code: result.exit_code,
            stdout: result.stdout,
            stderr: result.stderr,
        }));
    }
    // Update the output path to the host workspace path so the binary
    // can be referenced by subsequent run steps.
    harness.build_cmd.output = workspace.join(output_name);
    harness.status = HarnessStatus::Compiled;
    if harness.cmplog.is_some() {
        if let Some(failure) =
            compile_cmplog_companion(&mut harness, rt, workspace, options).await?
        {
            return Ok(CompileResult::Failed(failure));
        }
    }
    if let Some(failure) =
        crate::managed_mutator::compile_artifact(&mut harness, rt, workspace, options).await?
    {
        return Ok(CompileResult::Failed(failure));
    }
    Ok(CompileResult::Ok(Box::new(harness)))
}

/// Compile the `CmpLog` companion of an AFL++ harness: the same source, driver,
/// flags, and project sources as the main build, with `AFL_LLVM_CMPLOG=1` in
/// the sandbox environment (the one place that env is set; it is the
/// definition of a `CmpLog` build). On success the companion record gains the
/// exact binary digest, so a later `--cmplog` run stages exactly this build.
///
/// # Errors
/// Returns `ClassifiedError` only for infrastructure failures; a non-zero
/// compiler exit is returned as a [`CompileFailure`] for the caller's repair
/// loop.
async fn compile_cmplog_companion(
    harness: &mut Harness,
    rt: &dyn RuntimeAdapter,
    workspace: &Path,
    options: &hf_core::runtime::SandboxOptions,
) -> Result<Option<CompileFailure>, ClassifiedError> {
    let Some(companion) = harness.cmplog.as_mut() else {
        return Ok(None);
    };
    let container_ws = "/work";
    let source_name = source_filename(harness.language);
    let output_name = companion
        .build_cmd
        .output
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();
    let script = compile_script(
        &companion.build_cmd.compiler,
        &companion.build_cmd.args,
        &companion.build_cmd.extra_flags,
        container_ws,
        source_name,
        &output_name,
        &ProjectLinkInputs::collect(workspace, &[source_name]),
    );
    let cmd = vec!["bash".to_owned(), "-c".to_owned(), script];
    let limits = hf_core::runtime::ResourceLimits {
        max_mem_mb: 4096,
        max_cpus: 2,
        max_duration_secs: 120,
        env: std::collections::HashMap::from([(
            AFL_LLVM_CMPLOG_ENV.0.to_owned(),
            AFL_LLVM_CMPLOG_ENV.1.to_owned(),
        )]),
        ptrace: false,
    };
    let result = rt
        .run_command_opts(&cmd, workspace, &limits, options)
        .await?
        .require_completed("harness cmplog compile")?;
    if result.exit_code != 0 {
        return Ok(Some(CompileFailure {
            exit_code: result.exit_code,
            stdout: result.stdout,
            stderr: result.stderr,
        }));
    }
    let output = workspace.join(&output_name);
    companion.binary_sha256 = Some(sha256_file(&output)?);
    companion.build_cmd.output = output;
    Ok(None)
}

/// The compile-time environment that turns an afl-clang-fast build into its
/// `CmpLog` companion build (AFL++ 4.09c `instrumentation/README.cmplog.md`).
pub const AFL_LLVM_CMPLOG_ENV: (&str, &str) = ("AFL_LLVM_CMPLOG", "1");

/// Full SHA-256 of a just-compiled harness binary (our own build output, not
/// foreign input).
fn sha256_file(path: &Path) -> Result<String, ClassifiedError> {
    use sha2::{Digest as _, Sha256};
    use std::io::Read as _;

    let mut file = std::fs::File::open(path).map_err(|e| {
        ClassifiedError::Harness(format!("read compiled harness {}: {e}", path.display()))
    })?;
    let mut digest = Sha256::new();
    let mut chunk = [0_u8; 64 * 1024];
    loop {
        let read = file.read(&mut chunk).map_err(|e| {
            ClassifiedError::Harness(format!("hash compiled harness {}: {e}", path.display()))
        })?;
        if read == 0 {
            break;
        }
        digest.update(&chunk[..read]);
    }
    Ok(format!("{:x}", digest.finalize()))
}

/// Compile a Rust harness with cargo-fuzz: scaffold `fuzz/Cargo.toml` +
/// `fuzz/fuzz_targets/<name>.rs` beside the staged crate under test, then run
/// `cargo fuzz build`, copying the produced libFuzzer binary to the workspace
/// under the `output` name the run step expects.
///
/// The crate under test must already be staged into `workspace` (its
/// `Cargo.toml` + `src/`); its package name is read from that `Cargo.toml` so the
/// fuzz manifest's path dependency resolves.
async fn try_compile_cargo_fuzz(
    mut harness: Harness,
    rt: &dyn RuntimeAdapter,
    workspace: &Path,
    options: &hf_core::runtime::SandboxOptions,
) -> Result<CompileResult, ClassifiedError> {
    let output_name = harness
        .build_cmd
        .output
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();
    let target_name = crate::cargo_fuzz::sanitize_target_name(&output_name);

    // Derive the crate-under-test's package name from its staged Cargo.toml so
    // the fuzz manifest can depend on it by path. Without a staged crate there is
    // nothing to fuzz, so surface a clear validation error rather than a cryptic
    // cargo failure.
    let crate_toml_path = workspace.join("Cargo.toml");
    let crate_toml = std::fs::read_to_string(&crate_toml_path).map_err(|e| {
        ClassifiedError::Validation(format!(
            "Rust harness needs the target crate staged at {}, but its Cargo.toml \
             could not be read: {e}",
            crate_toml_path.display()
        ))
    })?;
    let crate_name =
        crate::cargo_fuzz::crate_name_from_cargo_toml(&crate_toml).ok_or_else(|| {
            ClassifiedError::Validation(format!(
                "could not find [package] name in {}",
                crate_toml_path.display()
            ))
        })?;

    // Lay out the cargo-fuzz project inside the workspace (Docker-mounted at
    // /work). fuzz_targets/<name>.rs is the generated `fuzz_target!` harness.
    rt.write_file(
        &workspace.join("fuzz").join("Cargo.toml"),
        &crate::cargo_fuzz::fuzz_cargo_toml(&crate_name, &target_name),
    )
    .await?;
    rt.write_file(
        &workspace
            .join("fuzz")
            .join("fuzz_targets")
            .join(format!("{target_name}.rs")),
        &harness.source,
    )
    .await?;

    let script = crate::cargo_fuzz::build_script(&target_name, &output_name, "/work");
    let cmd = vec!["bash".to_owned(), "-c".to_owned(), script];
    let limits = hf_core::runtime::ResourceLimits {
        max_mem_mb: 4096,
        max_cpus: 2,
        // cargo-fuzz compiles the crate + libfuzzer-sys from source; give it more
        // headroom than a single-file C build.
        max_duration_secs: 600,
        env: std::collections::HashMap::new(),
        ptrace: false,
    };
    let result = rt
        .run_command_opts(&cmd, workspace, &limits, options)
        .await?
        .require_completed("cargo-fuzz harness compile")?;
    if result.exit_code != 0 {
        return Ok(CompileResult::Failed(CompileFailure {
            exit_code: result.exit_code,
            stdout: result.stdout,
            stderr: result.stderr,
        }));
    }
    harness.build_cmd.output = workspace.join(&output_name);
    harness.status = HarnessStatus::Compiled;
    Ok(CompileResult::Ok(Box::new(harness)))
}

/// Compile a Go harness in the sandbox: write the fuzz test beside the
/// package it records, then run the fixed `go test -c -fuzz=...` argv from the
/// staged module root with module downloads disabled. `-c` compiles the test
/// binary and runs nothing, so no package test executes before the smoke
/// approval.
///
/// The build command is derived again from the source being compiled, not
/// taken from the record: the directory and test name a build uses are
/// decided by the text that was reviewed.
async fn try_compile_go_test(
    mut harness: Harness,
    rt: &dyn RuntimeAdapter,
    workspace: &Path,
    options: &hf_core::runtime::SandboxOptions,
) -> Result<CompileResult, ClassifiedError> {
    let recorded_output = harness
        .build_cmd
        .output
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    let build = go_build_command(
        harness.engine,
        &recorded_output,
        harness.sanitizer,
        &harness.source,
    )?;
    if !workspace.join("go.mod").is_file() {
        return Err(ClassifiedError::Validation(format!(
            "a Go harness needs the module staged at {}, but it has no go.mod; the project \
             root must be the Go module root",
            workspace.display()
        )));
    }
    let relative = crate::go_native::harness_path(&harness.source)?;
    let package_directory = relative.parent().unwrap_or(Path::new(""));
    if !workspace.join(package_directory).is_dir() {
        return Err(ClassifiedError::Validation(format!(
            "the Go harness records the package directory '{}', which is not in the staged \
             module",
            package_directory.display()
        )));
    }
    rt.write_file(&workspace.join(&relative), &harness.source)
        .await?;
    let output_name = build
        .output
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    let cmd = vec![
        "bash".to_owned(),
        "-c".to_owned(),
        crate::go_native::build_script(&build),
    ];
    let limits = hf_core::runtime::ResourceLimits {
        max_mem_mb: 4096,
        max_cpus: 2,
        // The first build compiles the standard library with fuzz
        // instrumentation into the run-owned cache.
        max_duration_secs: 600,
        env: crate::go_native::sandbox_env(),
        ptrace: false,
    };
    let result = rt
        .run_command_opts(&cmd, workspace, &limits, options)
        .await?
        .require_completed("Go harness compile")?;
    if result.exit_code != 0 {
        return Ok(CompileResult::Failed(CompileFailure {
            exit_code: result.exit_code,
            stdout: result.stdout,
            stderr: result.stderr,
        }));
    }
    harness.build_cmd = BuildCommand {
        output: workspace.join(output_name),
        ..build
    };
    harness.status = HarnessStatus::Compiled;
    Ok(CompileResult::Ok(Box::new(harness)))
}

/// "Build" a Python harness: write the script at the workspace root, then run
/// the fixed interpreter invocation that parses it and the selected module
/// and installs it as the executable harness. Nothing is imported, so no
/// project code runs before the smoke approval.
///
/// Like the Go path, the command is derived again from the source being
/// built: the module a build checks is decided by the text that was reviewed.
async fn try_check_python_script(
    mut harness: Harness,
    rt: &dyn RuntimeAdapter,
    workspace: &Path,
    options: &hf_core::runtime::SandboxOptions,
) -> Result<CompileResult, ClassifiedError> {
    let recorded_output = harness
        .build_cmd
        .output
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    let build = python_build_command(
        harness.engine,
        &recorded_output,
        harness.sanitizer,
        &harness.source,
    )?;
    rt.write_file(
        &workspace.join(crate::python_atheris::HARNESS_FILE),
        &harness.source,
    )
    .await?;
    let mut cmd = vec![build.compiler.clone()];
    cmd.extend(build.args.iter().cloned());
    let limits = hf_core::runtime::ResourceLimits {
        max_mem_mb: 1024,
        max_cpus: 1,
        max_duration_secs: 60,
        env: std::collections::HashMap::new(),
        ptrace: false,
    };
    let result = rt
        .run_command_opts(&cmd, workspace, &limits, options)
        .await?
        .require_completed("Python harness check")?;
    if result.exit_code != 0 {
        return Ok(CompileResult::Failed(CompileFailure {
            exit_code: result.exit_code,
            stdout: result.stdout,
            stderr: result.stderr,
        }));
    }
    harness.build_cmd = BuildCommand {
        output: workspace.join(&recorded_output),
        ..build
    };
    harness.status = HarnessStatus::Compiled;
    Ok(CompileResult::Ok(Box::new(harness)))
}

/// "Build" a JavaScript harness: write the module at the workspace root, then
/// run the fixed command that has Node.js parse it and the selected module
/// and installs it as the executable harness. Nothing is loaded, so no
/// project code runs before the smoke approval.
///
/// Like the other managed-language paths, the command is derived again from
/// the source being built.
async fn try_check_javascript_module(
    mut harness: Harness,
    rt: &dyn RuntimeAdapter,
    workspace: &Path,
    options: &hf_core::runtime::SandboxOptions,
) -> Result<CompileResult, ClassifiedError> {
    let recorded_output = harness
        .build_cmd
        .output
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    let build = javascript_build_command(
        harness.engine,
        &recorded_output,
        harness.sanitizer,
        &harness.source,
    )?;
    rt.write_file(
        &workspace.join(crate::js_jazzer::HARNESS_FILE),
        &harness.source,
    )
    .await?;
    let mut cmd = vec![build.compiler.clone()];
    cmd.extend(build.args.iter().cloned());
    let limits = hf_core::runtime::ResourceLimits {
        max_mem_mb: 1024,
        max_cpus: 1,
        max_duration_secs: 60,
        env: std::collections::HashMap::new(),
        ptrace: false,
    };
    let result = rt
        .run_command_opts(&cmd, workspace, &limits, options)
        .await?
        .require_completed("JavaScript harness check")?;
    if result.exit_code != 0 {
        return Ok(CompileResult::Failed(CompileFailure {
            exit_code: result.exit_code,
            stdout: result.stdout,
            stderr: result.stderr,
        }));
    }
    harness.build_cmd = BuildCommand {
        output: workspace.join(&recorded_output),
        ..build
    };
    harness.status = HarnessStatus::Compiled;
    Ok(CompileResult::Ok(Box::new(harness)))
}

/// Build a Java harness: write the class at the workspace root, then run the
/// fixed script that compiles it with every staged project source and writes
/// the self-starting jar. The script compiles with annotation processing
/// off, so `javac` runs no project code and nothing from the project
/// executes before the smoke approval.
///
/// Like the Go and Python paths, the command is derived again from the
/// source being built.
async fn try_compile_java_class(
    mut harness: Harness,
    rt: &dyn RuntimeAdapter,
    workspace: &Path,
    options: &hf_core::runtime::SandboxOptions,
) -> Result<CompileResult, ClassifiedError> {
    let recorded_output = harness
        .build_cmd
        .output
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    let build = java_build_command(
        harness.engine,
        &recorded_output,
        harness.sanitizer,
        &harness.source,
    )?;
    rt.write_file(
        &workspace.join(crate::jvm_jazzer::HARNESS_FILE),
        &harness.source,
    )
    .await?;
    let cmd = vec![
        "bash".to_owned(),
        "-c".to_owned(),
        crate::jvm_jazzer::build_script(&build)?,
    ];
    let limits = hf_core::runtime::ResourceLimits {
        max_mem_mb: 4096,
        max_cpus: 2,
        max_duration_secs: 600,
        env: std::collections::HashMap::new(),
        ptrace: false,
    };
    let result = rt
        .run_command_opts(&cmd, workspace, &limits, options)
        .await?
        .require_completed("Java harness compile")?;
    if result.exit_code != 0 {
        return Ok(CompileResult::Failed(CompileFailure {
            exit_code: result.exit_code,
            stdout: result.stdout,
            stderr: result.stderr,
        }));
    }
    harness.build_cmd = BuildCommand {
        output: workspace.join(&recorded_output),
        ..build
    };
    harness.status = HarnessStatus::Compiled;
    Ok(CompileResult::Ok(Box::new(harness)))
}

fn ensure_regular_directory(
    workspace: &Path,
    relative: &Path,
    label: &str,
) -> Result<PathBuf, ClassifiedError> {
    let workspace_metadata = std::fs::symlink_metadata(workspace).map_err(|error| {
        ClassifiedError::Harness(format!("smoke fuzz: cannot inspect workspace: {error}"))
    })?;
    if !workspace_metadata.file_type().is_dir() {
        return Err(ClassifiedError::Harness(
            "smoke fuzz: workspace is not a regular directory".to_owned(),
        ));
    }

    let mut current = workspace.to_path_buf();
    for component in relative.components() {
        let std::path::Component::Normal(component) = component else {
            return Err(ClassifiedError::Harness(format!(
                "smoke fuzz: {label} path must stay inside the workspace"
            )));
        };
        current.push(component);
        match std::fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_dir() => {}
            Ok(_) => {
                return Err(ClassifiedError::Harness(format!(
                    "smoke fuzz: {label} path is not a regular directory"
                )));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&current).map_err(|create_error| {
                    ClassifiedError::Harness(format!(
                        "smoke fuzz: cannot create {label} directory: {create_error}"
                    ))
                })?;
            }
            Err(error) => {
                return Err(ClassifiedError::Harness(format!(
                    "smoke fuzz: cannot inspect {label} path: {error}"
                )));
            }
        }
    }
    Ok(current)
}

/// Smoke error prefix: the engine ran but never exercised the harness (it
/// printed no progress, no throughput, and found no crash).
pub const SMOKE_NO_ACTIVITY: &str = "smoke fuzz: no fuzzer activity detected";

/// Smoke error: the sandbox wall-clock limit ended the run, so the harness
/// hung (or blocked) instead of returning to the engine.
pub const SMOKE_WALL_CLOCK_EXPIRED: &str = "smoke fuzz: sandbox wall-clock limit expired";

/// Engine output characters carried by a no-activity smoke error. The output
/// is the repair loop's only evidence of why the harness never ran, for
/// example libhfuzz's "Define `LLVMFuzzerTestOneInput`" or a non-zero return.
const SMOKE_FAILURE_OUTPUT_CHARS: usize = 2000;

/// The engine output a no-activity smoke error carries: terminal escape codes
/// removed and the END kept, because engines print their abort reason last
/// (AFL++ ends a long colored banner with "PROGRAM ABORT : ..."). A cut
/// excerpt starts with "...".
fn smoke_failure_excerpt(output: &str) -> String {
    let mut plain = String::with_capacity(output.len());
    let mut chars = output.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\u{1b}' {
            plain.push(c);
            continue;
        }
        // CSI sequences (ESC [ params final-byte) carry colors; any other
        // escape is dropped with the one character that follows it.
        if chars.next_if_eq(&'[').is_some() {
            for byte in chars.by_ref() {
                if ('@'..='~').contains(&byte) {
                    break;
                }
            }
        } else {
            chars.next();
        }
    }
    let plain = plain.trim();
    let count = plain.chars().count();
    if count <= SMOKE_FAILURE_OUTPUT_CHARS {
        return plain.to_owned();
    }
    let tail: String = plain
        .chars()
        .skip(count - SMOKE_FAILURE_OUTPUT_CHARS)
        .collect();
    format!("...{tail}")
}

/// The diagnostics of a smoke failure that a harness rewrite can address, or
/// `None` for every other error.
///
/// Only two smoke outcomes are harness-source defects: no fuzzer activity and
/// a hung run. A crash is a finding to triage, not to repair away; a rejected
/// review must stay independent of the generator; cancellation, staging,
/// configuration, and sandbox errors are not fixed by changing the source.
/// The matching is on this module's own messages, so producer and classifier
/// share one definition.
#[must_use]
pub fn repairable_smoke_failure(error: &ClassifiedError) -> Option<String> {
    let ClassifiedError::Harness(message) = error else {
        return None;
    };
    (message.starts_with(SMOKE_NO_ACTIVITY) || message == SMOKE_WALL_CLOCK_EXPIRED)
        .then(|| message.clone())
}

/// Map the staged harness binary to its path relative to `workspace`, the
/// part the sandbox sees under `/work`. Falls back to canonical paths when one
/// side reaches the host through a symlinked ancestor, then to the file name.
fn resolve_workspace_binary_relative(output: &Path, workspace: &Path) -> PathBuf {
    let normal_relative = |path: &Path| {
        !path.as_os_str().is_empty()
            && path
                .components()
                .all(|part| matches!(part, std::path::Component::Normal(_)))
    };
    if let Ok(rel) = output.strip_prefix(workspace) {
        if normal_relative(rel) {
            return rel.to_path_buf();
        }
    }
    // When `workspace` reaches the host through a symlinked ancestor (such as
    // `/tmp` -> `/private/tmp` on macOS) while `output` is canonicalized, a
    // lexical `strip_prefix` misses the shared root and would drop the staged
    // `runs/<id>/input/` prefix. Canonicalize both sides before falling back.
    // Mocked unit tests may pass synthetic paths that do not exist on disk, so
    // canonicalization failure is ignored here.
    if let Ok(canonical_workspace) = std::fs::canonicalize(workspace) {
        let canonical_output =
            std::fs::canonicalize(output).unwrap_or_else(|_| output.to_path_buf());
        if let Ok(rel) = canonical_output.strip_prefix(&canonical_workspace) {
            if normal_relative(rel) {
                return rel.to_path_buf();
            }
        }
    }
    output
        .file_name()
        .map_or_else(|| PathBuf::from("fuzz_target"), PathBuf::from)
}

/// Run a bounded smoke fuzz using one caller-resolved configuration and an
/// optional immutable sandbox image reference.
///
/// # Errors
/// Returns `ClassifiedError` when the configuration does not identify the
/// harness, has zero duration/resources, either path escapes the workspace,
/// the sandbox command fails, or no fuzzer activity is detected.
pub async fn smoke_fuzz_in_paths_with_config_and_sandbox_image(
    mut harness: Harness,
    rt: &dyn RuntimeAdapter,
    workspace: &Path,
    corpus_relative: &Path,
    output_relative: &Path,
    config: &hf_core::engine::FuzzRunConfig,
    sandbox_image: Option<String>,
) -> Result<Harness, ClassifiedError> {
    let duration_secs = validate_smoke_config(&harness, config)?;
    let safe_relative = |path: &Path| {
        !path.as_os_str().is_empty()
            && !path.is_absolute()
            && path
                .components()
                .all(|part| matches!(part, std::path::Component::Normal(_)))
    };
    if !safe_relative(output_relative) || !safe_relative(corpus_relative) {
        return Err(ClassifiedError::Harness(format!(
            "smoke fuzz: corpus/output paths must stay inside the workspace: {}, {}",
            corpus_relative.display(),
            output_relative.display(),
        )));
    }
    // Reference the binary by its container-internal path: the runtime mounts
    // the workspace at `/work` (matching `EngineRunner`), so the host path is
    // not valid inside the sandbox.
    let binary_relative = resolve_workspace_binary_relative(&harness.build_cmd.output, workspace);
    let binary = format!(
        "/work/{}",
        hf_core::runtime::posix_relative(&binary_relative)
    );

    // Every engine writes crash artifacts into the canonical `out` directory
    // so the subsequent Triage action can ingest the exact smoke findings.
    // LibFuzzer otherwise defaults to the process working directory, which
    // made Smoke Test report a crash while Triage appeared empty.
    let out_dir = ensure_regular_directory(workspace, output_relative, "output")?;

    // AFL++/honggfuzz drive the binary through their own fuzzer process, which
    // also needs an input directory on the mounted workspace. Create it (and
    // an AFL++ seed, which the driver requires) before launching.
    let corpus_container = format!(
        "/work/{}",
        hf_core::runtime::posix_relative(corpus_relative)
    );
    let out_container = format!(
        "/work/{}",
        hf_core::runtime::posix_relative(output_relative)
    );
    let corpus_dir = ensure_regular_directory(workspace, corpus_relative, "corpus")?;
    if matches!(
        harness.engine,
        EngineKind::AflPlusPlus | EngineKind::Honggfuzz
    ) {
        // AFL++ refuses to start with an empty input dir; ensure one seed.
        let seed = corpus_dir.join("seed");
        match std::fs::symlink_metadata(&seed) {
            Ok(metadata) if metadata.file_type().is_file() => {}
            Ok(_) => {
                return Err(ClassifiedError::Harness(
                    "smoke fuzz: seed path is not a regular file".to_owned(),
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                use std::io::Write as _;
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&seed)
                    .map_err(|e| {
                        ClassifiedError::Harness(format!("smoke fuzz: cannot create seed: {e}"))
                    })?;
                file.write_all(b"oxfuzz_smoke").map_err(|e| {
                    ClassifiedError::Harness(format!("smoke fuzz: cannot write seed: {e}"))
                })?;
            }
            Err(e) => {
                return Err(ClassifiedError::Harness(format!(
                    "smoke fuzz: cannot inspect seed: {e}"
                )));
            }
        }
    }

    let cmd = smoke_command(
        harness.engine,
        &binary,
        &corpus_container,
        &out_container,
        config,
    )?;
    let limits = hf_core::runtime::ResourceLimits {
        max_mem_mb: config.max_mem_mb,
        max_cpus: config.max_cpus,
        max_duration_secs: smoke_sandbox_duration(duration_secs),
        // The campaign's environment for the instance smoke actually runs, so
        // engine defaults (crashing AFL++ seeds kept as crashes, ...) apply
        // to qualification exactly as they will to the campaign.
        env: hf_engine::runner::run_env(harness.engine, &smoke_instance_config(config))?,
        ptrace: false,
    };
    let honggfuzz = harness.engine == EngineKind::Honggfuzz;
    let sandbox = hf_core::runtime::SandboxOptions {
        // Go writes failing inputs under its working directory; the output
        // directory is the writable place the crash scan reads.
        workdir: (harness.engine == EngineKind::GoNative).then(|| out_container.clone()),
        extra_mounts: vec![
            hf_core::runtime::SandboxMount::writable(corpus_dir, corpus_container),
            hf_core::runtime::SandboxMount::writable(out_dir.clone(), out_container.clone()),
        ],
        workspace_read_only: true,
        max_file_size_bytes: Some(hf_engine::runner::run_file_size_limit_bytes(harness.engine)),
        shm_size_mb: honggfuzz.then_some(hf_engine::honggfuzz::SHARED_MEMORY_MB),
        image: sandbox_image,
        ..hf_core::runtime::SandboxOptions::default()
    };
    crate::managed_mutator::validate_smoke(
        &harness,
        workspace,
        &binary_relative,
        sandbox.image.as_deref(),
    )?;
    hf_engine::managed_mutator::validate(harness.engine, config, workspace, &sandbox)?;
    let started = std::time::Instant::now();
    let result = rt
        .run_command_opts(&cmd, workspace, &limits, &sandbox)
        .await?;
    let ran_secs = started.elapsed().as_secs();
    match result.termination {
        hf_core::runtime::CommandTermination::Completed => {}
        hf_core::runtime::CommandTermination::TimedOut => {
            return Err(ClassifiedError::Harness(
                SMOKE_WALL_CLOCK_EXPIRED.to_owned(),
            ));
        }
        hf_core::runtime::CommandTermination::Cancelled => {
            return Err(ClassifiedError::Harness(
                "smoke fuzz: execution was cancelled".to_owned(),
            ));
        }
    }
    // Fuzzers write progress/crashes to stderr (libFuzzer) or stdout; parse both.
    let combined = format!("{}\n{}", result.stdout, result.stderr);
    if harness.engine == EngineKind::GoNative
        && hf_engine::go_native::failed_without_finding(result.exit_code, &combined)
    {
        return Err(ClassifiedError::Harness(format!(
            "smoke fuzz: the Go test binary exited {} without saving a failing input; \
             output: {}",
            result.exit_code,
            smoke_failure_excerpt(&combined)
        )));
    }
    if harness.engine == EngineKind::Atheris {
        if hf_engine::atheris::exited_outside_fuzzing(result.exit_code) {
            return Err(ClassifiedError::Harness(format!(
                "smoke fuzz: the Python harness exited {} outside fuzzing (an import or \
                 interpreter failure is not a finding); output: {}",
                result.exit_code,
                smoke_failure_excerpt(&combined)
            )));
        }
        if hf_engine::atheris::reports_no_instrumentation(&combined) {
            return Err(ClassifiedError::Harness(format!(
                "smoke fuzz: Atheris found no coverage in the selected module, so the run \
                 would be blind; output: {}",
                smoke_failure_excerpt(&combined)
            )));
        }
    }
    if harness.engine == EngineKind::Jazzer
        && hf_engine::jazzer::exited_outside_fuzzing(result.exit_code)
    {
        return Err(ClassifiedError::Harness(format!(
            "smoke fuzz: the Java harness exited {} outside fuzzing (a class that fails to \
             load is not a finding); output: {}",
            result.exit_code,
            smoke_failure_excerpt(&combined)
        )));
    }
    if harness.engine == EngineKind::JazzerJs
        && hf_engine::jazzerjs::exited_outside_fuzzing(result.exit_code)
    {
        if let Some(package) = missing_js_package(&combined) {
            return Err(ClassifiedError::Harness(format!(
                "smoke fuzz: the project does not carry the package '{package}' its code loads, \
                 and nothing is downloaded for it; install the project's dependencies so that \
                 its node_modules folder holds '{package}', then try again"
            )));
        }
        return Err(ClassifiedError::Harness(format!(
            "smoke fuzz: the JavaScript harness exited {} outside fuzzing (a module that \
             fails to load is not a finding); output: {}",
            result.exit_code,
            smoke_failure_excerpt(&combined)
        )));
    }
    let mutator_exercised =
        crate::managed_mutator::observe_smoke(&mut harness, &combined, result.exit_code);
    let execs = smoke_execs_per_sec(harness.engine, &out_dir, &combined);
    let crashes = parse_crashes(&combined).max(count_smoke_artifacts(harness.engine, &out_dir));
    // The harness is valid only if the fuzzer actually exercised the target. A
    // crash (even at 0 exec/s, found immediately) proves it did. Otherwise we
    // require measured throughput. HARNESS_STANDARD requires execs/sec > 0: a
    // harness that deadlocks right after libFuzzer prints `INITED` (then is
    // killed at the sandbox cap) must NOT be promoted just because the log
    // contains "inited"/"done".
    //
    // libFuzzer emits a parseable `exec/s: N`, so require `execs > 0` for it
    // (closing the INITED-then-hang loophole). AFL++ and
    // honggfuzz print engine-specific status whose rate `parse_execs_per_sec`
    // may not capture, so keep the lenient throughput-marker check for them
    // rather than risk rejecting a genuinely-running smoke.
    let lower = combined.to_ascii_lowercase();
    let ran = if matches!(
        harness.engine,
        EngineKind::LibFuzzer | EngineKind::Atheris | EngineKind::Jazzer | EngineKind::JazzerJs
    ) {
        execs > 0.0 || crashes > 0
    } else {
        execs > 0.0
            || crashes > 0
            || lower.contains("exec/s")
            || lower.contains("exec speed")
            || lower.contains("cycles done")
            // honggfuzz progress markers ("Iterations: N", "Speed: N/sec"): the
            // AFL/libFuzzer literals above never appear in honggfuzz output, so
            // without these a clean honggfuzz smoke run is rejected as inactive.
            || lower.contains("iterations")
            || lower.contains("speed")
    };
    if !ran && harness.custom_mutator.is_none() {
        return Err(ClassifiedError::Harness(format!(
            "{SMOKE_NO_ACTIVITY}; output: {}",
            smoke_failure_excerpt(&combined)
        )));
    }
    let passed = crashes == 0 && ran && mutator_exercised;
    let summary = SmokeRunSummary {
        duration_secs: ran_secs,
        execs_per_sec: execs,
        crashes,
        passed,
        source_sha256: None,
        binary_sha256: None,
        run_id: None,
    };
    harness.smoke_run = Some(summary);
    // `SmokePassed` means the harness is viable -- it built and the fuzzer
    // actually exercised the target. A crash found during smoke does NOT make
    // the harness `Failed`: a harness that drives the target well enough to find
    // a bug is a working harness (and the crash is worth triaging). The crash
    // signal lives in `smoke_run.passed`/`crashes`, not in the status. Only a
    // harness the fuzzer could not run at all is `Failed`, and that path already
    // returned `Err` above.
    harness.status = if ran && mutator_exercised {
        HarnessStatus::SmokePassed
    } else {
        HarnessStatus::Failed
    };
    Ok(harness)
}

fn count_smoke_artifacts(engine: EngineKind, out_dir: &Path) -> u32 {
    hf_crash::ingest_for_engine(out_dir, engine, uuid::Uuid::nil(), uuid::Uuid::nil())
        .map_or(0, |result| {
            u32::try_from(result.crashes.len()).unwrap_or(u32::MAX)
        })
}

fn validate_smoke_config(
    harness: &Harness,
    config: &hf_core::engine::FuzzRunConfig,
) -> Result<u64, ClassifiedError> {
    if config.harness_id != harness.id || config.engine != harness.engine {
        return Err(ClassifiedError::Harness(
            "smoke fuzz: run configuration does not identify the active harness".to_owned(),
        ));
    }
    if config.sanitizer != harness.sanitizer {
        return Err(ClassifiedError::Harness(
            "smoke fuzz: run configuration sanitizer does not match the harness".to_owned(),
        ));
    }
    let duration_secs = config.duration.map_or(0, |duration| duration.as_secs());
    if duration_secs == 0 || config.max_mem_mb == 0 || config.max_cpus == 0 {
        return Err(ClassifiedError::Harness(
            "smoke fuzz: duration, memory, and CPU limits must be greater than zero".to_owned(),
        ));
    }
    Ok(duration_secs)
}

/// Build the engine-appropriate smoke-fuzz command.
///
/// Every engine arm reuses the real `hf-engine` adapter argument builder with
/// the caller-resolved single-instance config, so smoke qualifies exactly the
/// argv shape the campaign runs (flags, corpus, artifacts, resolved knobs).
/// Syzkaller has no userspace-harness smoke run.
///
/// Smoke is a bounded qualification probe, not a throughput campaign: it runs
/// exactly one engine instance regardless of the CPU allocation, so a raised
/// allocation (libFuzzer fork mode, the AFL++ coordinator, honggfuzz threads)
/// never changes the qualification argv or its exit-code evidence.
///
/// # Errors
/// Returns `ClassifiedError::Harness` for engines that cannot be smoke-fuzzed
/// (currently syzkaller).
fn smoke_command(
    engine: EngineKind,
    binary: &str,
    corpus: &str,
    out: &str,
    config: &hf_core::engine::FuzzRunConfig,
) -> Result<Vec<String>, ClassifiedError> {
    let single_instance = smoke_instance_config(config);
    match engine {
        EngineKind::LibFuzzer => {
            hf_engine::libfuzzer::build_run_args(&single_instance, binary, corpus, out)
        }
        EngineKind::AflPlusPlus => {
            hf_engine::afl::build_run_args(&single_instance, binary, corpus, out)
        }
        EngineKind::Honggfuzz => {
            hf_engine::honggfuzz::build_run_args(&single_instance, binary, corpus, out)
        }
        EngineKind::Syzkaller => Err(ClassifiedError::Harness(
            "smoke fuzz does not apply to syzkaller: it fuzzes an instrumented \
             kernel image, not a userspace harness binary"
                .to_owned(),
        )),
        EngineKind::GoNative => {
            hf_engine::go_native::build_run_args(&single_instance, binary, corpus, out)
        }
        EngineKind::Atheris => {
            hf_engine::atheris::build_run_args(&single_instance, binary, corpus, out)
        }
        EngineKind::Jazzer => {
            hf_engine::jazzer::build_run_args(&single_instance, binary, corpus, out)
        }
        EngineKind::JazzerJs => {
            hf_engine::jazzerjs::build_run_args(&single_instance, binary, corpus, out)
        }
    }
}

/// The configuration of the one engine instance smoke runs: the campaign's
/// config with the CPU allocation pinned to a single instance. Both the smoke
/// argv and its environment derive from it.
fn smoke_instance_config(
    config: &hf_core::engine::FuzzRunConfig,
) -> hf_core::engine::FuzzRunConfig {
    let mut single_instance = config.clone();
    single_instance.max_cpus = 1;
    single_instance
}

/// Wall-clock budget for the smoke sandbox: the fuzzer's own self-limit plus
/// headroom for container startup, corpus loading, and sanitizer shutdown.
///
/// The fuzzer's `-max_total_time`/`-V`/`--run_time` clock starts only after the
/// container has booted and loaded the corpus, whereas the sandbox wall-clock
/// starts at container launch. Without headroom the sandbox always expires
/// first, so a healthy non-crashing harness that runs its full budget is killed
/// and reported as a wall-clock timeout before its activity is ever measured.
/// Mirrors `hf_engine::runner`'s production-run behavior.
fn smoke_sandbox_duration(duration_secs: u64) -> u64 {
    duration_secs.saturating_add(hf_engine::runner::SANDBOX_TIMEOUT_HEADROOM_SECS)
}

/// Construct the `CmpLog` companion build for an AFL++ harness: the same
/// compiler, sanitizer flags, and project sources as the main build, compiled
/// with `AFL_LLVM_CMPLOG=1` (the definition of a `CmpLog` build; AFL++ 4.09c
/// `instrumentation/README.cmplog.md`) into `<output_name>.cmplog` beside the
/// main binary. The companion carries the main build's sanitizer flags so the
/// comparison operands it logs come from the same binary semantics; it never
/// produces findings of its own -- afl-fuzz `-c` only reads its logged
/// comparisons.
///
/// # Errors
/// Returns `ClassifiedError::Harness` for a non-AFL++ engine or a language
/// AFL++ cannot drive (`CmpLog` is afl-clang-fast instrumentation; Rust targets
/// build through cargo-fuzz and have no companion path).
pub fn cmplog_build_command(
    engine: EngineKind,
    lang: TargetLanguage,
    output_name: &str,
    sanitizer: hf_core::target::Sanitizer,
) -> Result<BuildCommand, ClassifiedError> {
    cmplog_build_command_for_source(engine, lang, output_name, sanitizer, "")
}

/// The source-aware [`cmplog_build_command`]: the companion compiles the same
/// source as the main build, so it follows the main build's driver choice --
/// a persistent-mode harness's companion links no libFuzzer driver either.
///
/// # Errors
/// See [`cmplog_build_command`].
pub fn cmplog_build_command_for_source(
    engine: EngineKind,
    lang: TargetLanguage,
    output_name: &str,
    sanitizer: hf_core::target::Sanitizer,
    source: &str,
) -> Result<BuildCommand, ClassifiedError> {
    if engine != EngineKind::AflPlusPlus {
        return Err(ClassifiedError::Harness(format!(
            "a CmpLog companion build applies only to the afl++ engine (requested '{}'); \
             CmpLog is AFL++ instrumentation paired with afl-fuzz -c",
            engine.as_str()
        )));
    }
    if !engine.supports_language(lang) {
        return Err(ClassifiedError::Harness(format!(
            "a CmpLog companion build requires a language afl++ can drive; \
             {lang:?} harnesses have no CmpLog path"
        )));
    }
    build_command_for_source(
        engine,
        lang,
        &format!("{output_name}{}", hf_engine::afl::CMPLOG_BINARY_SUFFIX),
        sanitizer,
        source,
    )
}

/// Construct a build command for an engine + language + sanitizer.
///
/// Harnessability is a language capability, checked before any engine- or
/// sanitizer-specific construction (Engineering Protocol 2.19): a
/// discovered-but-unsupported language (Go, Python today) fails here with its
/// name and the supported set from `TargetLanguage::harnessable`, never
/// falling through to a C-style build the admission checks happened to skip.
///
/// Rust targets are always built with cargo-fuzz (libfuzzer-sys), regardless of
/// the requested engine, since that is the only supported Rust fuzzing backend;
/// the produced libFuzzer binary is then driven by the libFuzzer run path. C/C++
/// targets use the engine-correct instrumenting compiler.
///
/// Sanitizer mapping (all verified against the pinned sandbox image; see
/// `docs/standards/ENGINE_ADAPTER_STANDARD.md`):
///
/// - `Address`: the default build (`-fsanitize=address`), unchanged.
/// - `Undefined`: `-fsanitize=undefined -fno-sanitize-recover=undefined`
///   (halt-on-error: a finding must terminate the process so the engine
///   records a crash). afl-clang-fast and hfuzz-cc are clang wrappers and pass
///   the flags through; AFL++'s own `AFL_USE_UBSAN=1` is deliberately not
///   used because in the pinned 4.09c it expands to `-fsanitize-trap=...`,
///   which kills the process with no diagnostics for the triage pipeline.
/// - `None`/`Memory`/`Thread`, and any non-`Address` choice for Rust or
///   syzkaller, are rejected: the sandbox cannot honor them and silently
///   building something else would mislabel every finding the run produces.
///
/// # Errors
/// Returns `ClassifiedError::Harness` for an engine/language/sanitizer
/// combination the sandbox toolchain cannot build.
pub fn build_command(
    engine: EngineKind,
    lang: TargetLanguage,
    output_name: &str,
    sanitizer: hf_core::target::Sanitizer,
) -> Result<BuildCommand, ClassifiedError> {
    build_command_for_source(engine, lang, output_name, sanitizer, "")
}

/// The build command of a Go target. Go builds only under the go-native
/// engine, takes no sanitizer selection (the Go runtime is the checker), and
/// derives its exact `go test -c` argv from the harness source; without a
/// source (an admission check before any draft exists) the command names the
/// tool and the requested output only.
fn go_build_command(
    engine: EngineKind,
    output_name: &str,
    sanitizer: hf_core::target::Sanitizer,
    source: &str,
) -> Result<BuildCommand, ClassifiedError> {
    if !cfg!(feature = "go-native-fuzzing") {
        return Err(ClassifiedError::Harness(
            "this build does not include Go native fuzzing (feature go-native-fuzzing)".to_owned(),
        ));
    }
    if engine != EngineKind::GoNative {
        return Err(ClassifiedError::Harness(format!(
            "Go targets build only for the go-native engine, not '{}'; enable it under \
             [fuzzing] enabled_engines and pass --engine go-native",
            engine.as_str()
        )));
    }
    if sanitizer != hf_core::target::Sanitizer::Address {
        return Err(ClassifiedError::Harness(format!(
            "sanitizer '{}' does not apply to Go targets: the Go runtime's own checks (bounds, \
             nil dereference, concurrent map access) report as panics, and no sanitizer build \
             is offered; leave the sanitizer at its default",
            sanitizer.as_str()
        )));
    }
    if source.is_empty() {
        return Ok(BuildCommand {
            compiler: "go".to_owned(),
            args: vec!["test".to_owned(), "-c".to_owned()],
            output: PathBuf::from(output_name),
            extra_flags: Vec::new(),
        });
    }
    crate::go_native::build_command(source, output_name)
}

/// The build command of a Python target. Python builds only under the
/// atheris engine and takes no sanitizer selection (the interpreter is
/// memory-safe; native extensions are outside the supported class). Without
/// a source (an admission check before any draft exists) the command names
/// the interpreter and the requested output only.
fn python_build_command(
    engine: EngineKind,
    output_name: &str,
    sanitizer: hf_core::target::Sanitizer,
    source: &str,
) -> Result<BuildCommand, ClassifiedError> {
    if !cfg!(feature = "python-atheris") {
        return Err(ClassifiedError::Harness(
            "this build does not include Python fuzzing (feature python-atheris)".to_owned(),
        ));
    }
    if engine != EngineKind::Atheris {
        return Err(ClassifiedError::Harness(format!(
            "Python targets build only for the atheris engine, not '{}'; enable it under \
             [fuzzing] enabled_engines and pass --engine atheris",
            engine.as_str()
        )));
    }
    if sanitizer != hf_core::target::Sanitizer::Address {
        return Err(ClassifiedError::Harness(format!(
            "sanitizer '{}' does not apply to Python targets: an uncaught exception is the \
             finding, and native extensions (the code a sanitizer would check) are outside \
             the supported class; leave the sanitizer at its default",
            sanitizer.as_str()
        )));
    }
    if source.is_empty() {
        return Ok(BuildCommand {
            compiler: "python3".to_owned(),
            args: vec!["-I".to_owned()],
            output: PathBuf::from(output_name),
            extra_flags: Vec::new(),
        });
    }
    crate::python_atheris::build_command(source, output_name)
}

/// The build command of a Java target. Java builds only under the jazzer
/// engine and takes no sanitizer selection (the JVM is memory-safe; Jazzer's
/// own bug detectors are always on). Without a source the command names the
/// compiler and the requested output only.
fn java_build_command(
    engine: EngineKind,
    output_name: &str,
    sanitizer: hf_core::target::Sanitizer,
    source: &str,
) -> Result<BuildCommand, ClassifiedError> {
    if !cfg!(feature = "jvm-jazzer") {
        return Err(ClassifiedError::Harness(
            "this build does not include JVM fuzzing (feature jvm-jazzer)".to_owned(),
        ));
    }
    if engine != EngineKind::Jazzer {
        return Err(ClassifiedError::Harness(format!(
            "Java targets build only for the jazzer engine, not '{}'; enable it under \
             [fuzzing] enabled_engines and pass --engine jazzer",
            engine.as_str()
        )));
    }
    if sanitizer != hf_core::target::Sanitizer::Address {
        return Err(ClassifiedError::Harness(format!(
            "sanitizer '{}' does not apply to Java targets: an uncaught exception or a Jazzer \
             bug-detector report is the finding; leave the sanitizer at its default",
            sanitizer.as_str()
        )));
    }
    if source.is_empty() {
        return Ok(BuildCommand {
            compiler: "javac".to_owned(),
            args: Vec::new(),
            output: PathBuf::from(output_name),
            extra_flags: Vec::new(),
        });
    }
    crate::jvm_jazzer::build_command(source, output_name)
}

/// The build command of a JavaScript target. JavaScript builds only under
/// the jazzer-js engine and takes no sanitizer selection (the runtime is
/// memory-safe; native addons are outside the supported class). Without a
/// source the command names the shell and the requested output only.
fn javascript_build_command(
    engine: EngineKind,
    output_name: &str,
    sanitizer: hf_core::target::Sanitizer,
    source: &str,
) -> Result<BuildCommand, ClassifiedError> {
    if !cfg!(feature = "js-jazzer") {
        return Err(ClassifiedError::Harness(
            "this build does not include JavaScript fuzzing (feature js-jazzer)".to_owned(),
        ));
    }
    if engine != EngineKind::JazzerJs {
        return Err(ClassifiedError::Harness(format!(
            "JavaScript targets build only for the jazzer-js engine, not '{}'; enable it \
             under [fuzzing] enabled_engines and pass --engine jazzer-js",
            engine.as_str()
        )));
    }
    if sanitizer != hf_core::target::Sanitizer::Address {
        return Err(ClassifiedError::Harness(format!(
            "sanitizer '{}' does not apply to JavaScript targets: an uncaught exception or a \
             Jazzer.js bug-detector report is the finding, and native addons (the code a \
             sanitizer would check) are outside the supported class; leave the sanitizer at \
             its default",
            sanitizer.as_str()
        )));
    }
    if source.is_empty() {
        return Ok(BuildCommand {
            compiler: "sh".to_owned(),
            args: Vec::new(),
            output: PathBuf::from(output_name),
            extra_flags: Vec::new(),
        });
    }
    crate::js_jazzer::build_command(source, output_name)
}

/// The source-aware [`build_command`]. One harness property only the source
/// can state is read here: an AFL++ persistent-mode harness
/// ([`crate::persistent::is_persistent_source`]) owns `main` and the
/// forkserver loop, so it links AFL++'s instrumentation runtime but NOT the
/// `-fsanitize=fuzzer` libFuzzer driver -- `__AFL_FUZZ_INIT()` and the driver
/// both define `__afl_sharedmem_fuzzing` strongly and cannot link together.
/// Every other engine/language/source combination produces exactly what
/// [`build_command`] produces.
///
/// # Errors
/// Returns `ClassifiedError::Harness` for an engine/language/sanitizer
/// combination the sandbox toolchain cannot build.
pub fn build_command_for_source(
    engine: EngineKind,
    lang: TargetLanguage,
    output_name: &str,
    sanitizer: hf_core::target::Sanitizer,
    source: &str,
) -> Result<BuildCommand, ClassifiedError> {
    if !lang.harnessable() {
        return Err(ClassifiedError::Harness(format!(
            "harness generation is not yet available for {} targets; harnessable languages: {}",
            lang.as_str(),
            TargetLanguage::harnessable_ids(),
        )));
    }
    if lang == TargetLanguage::Go {
        return go_build_command(engine, output_name, sanitizer, source);
    }
    if lang == TargetLanguage::Python {
        return python_build_command(engine, output_name, sanitizer, source);
    }
    if lang == TargetLanguage::Java {
        return java_build_command(engine, output_name, sanitizer, source);
    }
    if lang == TargetLanguage::JavaScript {
        return javascript_build_command(engine, output_name, sanitizer, source);
    }
    if lang == TargetLanguage::Rust {
        if sanitizer != hf_core::target::Sanitizer::Address {
            return Err(ClassifiedError::Harness(format!(
                "sanitizer '{}' is not available for Rust fuzz targets: cargo-fuzz \
                 (libfuzzer-sys) builds them with AddressSanitizer only -- rustc has no \
                 UndefinedBehaviorSanitizer on this path, and the memory/thread/none \
                 choices are not admitted for Rust by the harness pipeline",
                sanitizer.as_str()
            )));
        }
        return Ok(BuildCommand {
            compiler: "cargo".to_owned(),
            args: vec![
                "fuzz".to_owned(),
                "build".to_owned(),
                crate::cargo_fuzz::sanitize_target_name(output_name),
            ],
            output: PathBuf::from(output_name),
            extra_flags: Vec::new(),
        });
    }
    // C++ harnesses/targets must be compiled and, crucially, LINKED with the
    // C++ compiler driver so the C++ standard library is pulled in; the C
    // drivers (`clang`/`afl-clang-fast`/`hfuzz-cc`) compile `.cc` but leave
    // `operator new`/`std::__throw_*` undefined at link time, a failure no
    // source-level harness repair can fix.
    let is_cpp = lang == TargetLanguage::Cpp;
    match engine {
        // Admission rejects this combination earlier (supports_language); the
        // constructor still refuses it rather than emitting a C build command
        // for a Go engine.
        EngineKind::GoNative => Err(ClassifiedError::Harness(
            "the go-native engine builds only Go targets".to_owned(),
        )),
        EngineKind::Atheris => Err(ClassifiedError::Harness(
            "the atheris engine builds only Python targets".to_owned(),
        )),
        EngineKind::Jazzer => Err(ClassifiedError::Harness(
            "the jazzer engine builds only Java targets".to_owned(),
        )),
        EngineKind::JazzerJs => Err(ClassifiedError::Harness(
            "the jazzer-js engine builds only JavaScript targets".to_owned(),
        )),
        EngineKind::LibFuzzer => Ok(BuildCommand {
            compiler: if is_cpp { "clang++" } else { "clang" }.to_owned(),
            args: c_sanitizer_args(engine, is_cpp, sanitizer, true)?,
            output: PathBuf::from(output_name),
            extra_flags: Vec::new(),
        }),
        EngineKind::AflPlusPlus => Ok(BuildCommand {
            compiler: if is_cpp {
                "afl-clang-fast++"
            } else {
                "afl-clang-fast"
            }
            .to_owned(),
            // A persistent-mode source owns `main` and the forkserver loop:
            // it links the instrumentation runtime but not the libFuzzer
            // driver (their `__afl_sharedmem_fuzzing` definitions conflict).
            args: c_sanitizer_args(
                engine,
                is_cpp,
                sanitizer,
                !crate::persistent::is_persistent_source(source),
            )?,
            output: PathBuf::from(output_name),
            extra_flags: Vec::new(),
        }),
        EngineKind::Honggfuzz => Ok(BuildCommand {
            // The pinned honggfuzz 2.6 install ships `hfuzz-clang++` as the C++
            // driver; no `hfuzz-c++` binary exists in the sandbox image.
            compiler: if is_cpp { "hfuzz-clang++" } else { "hfuzz-cc" }.to_owned(),
            args: c_sanitizer_args(engine, is_cpp, sanitizer, false)?,
            output: PathBuf::from(output_name),
            extra_flags: Vec::new(),
        }),
        // syzkaller fuzzes a kernel built with coverage instrumentation rather
        // than a per-function harness binary; this represents the kernel build.
        EngineKind::Syzkaller => {
            if sanitizer != hf_core::target::Sanitizer::Address {
                return Err(ClassifiedError::Harness(format!(
                    "sanitizer '{}' does not apply to the syzkaller kernel build \
                     (KASAN/UBSAN are kernel-image configuration, not harness \
                     compile flags)",
                    sanitizer.as_str()
                )));
            }
            Ok(BuildCommand {
                compiler: "make".to_owned(),
                args: vec!["CONFIG_KCOV=y".to_owned(), "CONFIG_DEBUG_INFO=y".to_owned()],
                output: PathBuf::from(output_name),
                extra_flags: Vec::new(),
            })
        }
    }
}

/// Where the sandbox image keeps the libc++ built with `MemorySanitizer` and
/// the libFuzzer archive built against it (`docker/sandbox/Dockerfile`).
const MSAN_LIBCXX_ROOT: &str = "/opt/oxfuzz/msan-libcxx";

/// Sanitizer compile flags for a C/C++ harness build. `fuzzer_driver` adds
/// `-fsanitize=fuzzer`, the libFuzzer-compatible driver the libFuzzer and AFL++
/// harnesses link; honggfuzz instruments through `hfuzz-cc` instead.
///
/// `memory` and `thread` are admitted only for the engine and language pairs
/// that recorded a planted bug in the pinned sandbox image
/// (`ENGINE_ADAPTER_STANDARD.md` section 3.5).
///
/// # Errors
/// Returns `ClassifiedError::Harness` for a sanitizer the sandbox cannot honor
/// for this engine and language, naming the reason.
fn c_sanitizer_args(
    engine: EngineKind,
    is_cpp: bool,
    sanitizer: hf_core::target::Sanitizer,
    fuzzer_driver: bool,
) -> Result<Vec<String>, ClassifiedError> {
    use hf_core::target::Sanitizer;
    let mut args = Vec::new();
    // A C++ MemorySanitizer build cannot take the packaged libFuzzer driver:
    // it links the uninstrumented libstdc++. The flag then only instruments,
    // and the image's libFuzzer built against the instrumented libc++ is
    // linked by path below.
    let msan_cpp = is_cpp && sanitizer == Sanitizer::Memory;
    if fuzzer_driver {
        args.push(
            if msan_cpp {
                "-fsanitize=fuzzer-no-link"
            } else {
                "-fsanitize=fuzzer"
            }
            .to_owned(),
        );
    }
    match sanitizer {
        Sanitizer::Address => args.push("-fsanitize=address".to_owned()),
        Sanitizer::Undefined => {
            args.push("-fsanitize=undefined".to_owned());
            // Halt-on-error: a UBSan finding must terminate the process so the
            // engine records a crash; the recoverable default would log and
            // continue past the bug.
            args.push("-fno-sanitize-recover=undefined".to_owned());
        }
        Sanitizer::None => {
            return Err(ClassifiedError::Harness(
                "a harness build without a sanitizer is not admitted: the pipeline's \
                 crash evidence (classification, dedup, triage) comes from sanitizer \
                 reports"
                    .to_owned(),
            ));
        }
        Sanitizer::Memory => {
            if is_cpp && engine == EngineKind::AflPlusPlus {
                return Err(ClassifiedError::Harness(
                    "sanitizer 'memory' is not admitted for C++ targets under AFL++: in the \
                     pinned sandbox image an AFL++ binary built against the instrumented \
                     libc++ does not start its forkserver. Use libFuzzer or honggfuzz"
                        .to_owned(),
                ));
            }
            args.push("-fsanitize=memory".to_owned());
            // Origins name the allocation or stack slot the uninitialized value
            // came from; without them a report gives only the use site.
            args.push("-fsanitize-memory-track-origins".to_owned());
            if is_cpp {
                // MemorySanitizer reports a clean C++ target as buggy unless
                // the standard library is instrumented too, so the build
                // takes the image's MSan-built libc++ in place of libstdc++.
                args.extend([
                    "-stdlib=libc++".to_owned(),
                    "-nostdinc++".to_owned(),
                    "-isystem".to_owned(),
                    format!("{MSAN_LIBCXX_ROOT}/include/c++/v1"),
                    format!("-L{MSAN_LIBCXX_ROOT}/lib"),
                    format!("-Wl,-rpath,{MSAN_LIBCXX_ROOT}/lib"),
                ]);
                if fuzzer_driver {
                    args.push(format!("{MSAN_LIBCXX_ROOT}/lib/libFuzzer-msan.a"));
                }
            }
        }
        Sanitizer::Thread => {
            if engine == EngineKind::AflPlusPlus {
                return Err(ClassifiedError::Harness(
                    "sanitizer 'thread' is not admitted for AFL++: in the pinned sandbox \
                     image ThreadSanitizer reports a data race inside the AFL++ \
                     forkserver runtime for an input that never reaches a race, so \
                     every finding would be suspect. Use libFuzzer or honggfuzz"
                        .to_owned(),
                ));
            }
            args.push("-fsanitize=thread".to_owned());
        }
    }
    args.push("-g".to_owned());
    Ok(args)
}

/// Extract the first fenced code block from a string.
fn extract_code_block(s: &str) -> Option<String> {
    let start = s.find("```")?;
    let after_start = &s[start + 3..];
    // Skip the language tag line (e.g. "c\n").
    let after_lang = after_start
        .find('\n')
        .map_or(after_start, |i| &after_start[i + 1..]);
    let end = after_lang.find("```")?;
    Some(after_lang[..end].to_owned())
}

/// The package Node.js reports missing (`Cannot find module 'jszip'`), when it
/// is a package and not one of the project's own files.
fn missing_js_package(output: &str) -> Option<&str> {
    ["Cannot find module '", "Cannot find package '"]
        .iter()
        .find_map(|lead| {
            let rest = &output[output.find(lead)? + lead.len()..];
            rest.split('\'').next()
        })
        .filter(|name| !name.is_empty() && !name.starts_with(['.', '/']))
}

/// Execution rate of a finished smoke run.
///
/// AFL++ records its measured rate in `fuzzer_stats`, which campaigns already
/// read; its console lines carry per-test-case numbers that are not rates, so
/// scraping them reported nonsense into the approval evidence. Other engines,
/// and an AFL++ run without a measured snapshot, are read from their output.
fn smoke_execs_per_sec(engine: EngineKind, out_dir: &Path, output: &str) -> f64 {
    let measured = (engine == EngineKind::AflPlusPlus)
        .then(|| {
            // Swallowed: a missing, unsafe or malformed stats file only means
            // this run has no engine-recorded rate; the output scrape below
            // still decides whether the harness ran.
            hf_engine::afl::read_fuzzer_stats(out_dir).ok().flatten()
        })
        .flatten()
        // The startup snapshot (run_time 0) divides a few calibration execs by
        // almost no time; its rate is not a measurement.
        .filter(|stats| stats.run_time_secs != Some(0))
        .and_then(|stats| stats.execs_per_sec)
        .filter(|rate| rate.is_finite() && *rate > 0.0);
    measured.unwrap_or_else(|| parse_execs_per_sec(output))
}

/// Parse execs/sec from fuzzer stdout.
fn parse_execs_per_sec(stdout: &str) -> f64 {
    // Match libFuzzer's "exec/s: N" as well as "5000 execs/sec" and
    // "execs_per_sec : 500.0". libFuzzer prints exec/s many times (starting at
    // 0 in the first sub-second window), so report the peak observed.
    let mut max = 0.0_f64;
    for line in stdout.lines() {
        let lower = line.to_ascii_lowercase();
        // Go native steady-state status: `fuzz: elapsed: 3s, execs: 12345
        // (4115/sec), ...`. The rate is the parenthesized value; consumed
        // whole before the generic branches, which would read the elapsed
        // seconds or the cumulative exec count as the rate.
        if lower.contains("fuzz: elapsed:") && lower.contains("/sec)") {
            if let Some(sec_at) = lower.find("/sec)") {
                if let Some(open) = line[..sec_at].rfind('(') {
                    if let Ok(rate) = line[open + 1..sec_at].trim().parse::<f64>() {
                        max = max.max(rate);
                    }
                }
            }
            continue;
        }
        // libFuzzer: "#1024 pulse cov: .. exec/s: 5000 ..".
        if let Some(pos) = lower.find("exec/s") {
            let after = &line[pos + "exec/s".len()..];
            if let Some(n) = first_number(after) {
                max = max.max(n);
            }
        } else if let Some(pos) = lower.find("execs") {
            // "5000 execs/sec" (number before) or "execs_per_sec : 500.0".
            let before = &line[..pos];
            let after = &line[pos + "execs".len()..];
            if let Some(n) = last_number(before).or_else(|| first_number(after)) {
                max = max.max(n);
            }
        } else if let Some(pos) = lower.find("speed") {
            // honggfuzz reports "Speed: 5000/sec"; AFL's UI prints
            // "exec speed : 1234/sec". Neither contains "exec/s"/"execs", so
            // without this branch their throughput is invisible and a clean
            // non-crashing smoke run is wrongly rejected as inactive.
            let after = &line[pos + "speed".len()..];
            if let Some(n) = first_number(after) {
                max = max.max(n);
            }
        }
    }
    max
}

fn last_number(s: &str) -> Option<f64> {
    let tokens = s
        .split(|c: char| !c.is_ascii_digit() && c != '.')
        .filter(|t| !t.is_empty());
    let mut last = None;
    for t in tokens {
        if let Ok(v) = t.parse::<f64>() {
            last = Some(v);
        }
    }
    last
}

fn first_number(s: &str) -> Option<f64> {
    s.split(|c: char| !c.is_ascii_digit() && c != '.')
        .find(|t| !t.is_empty())
        .and_then(|t| t.parse::<f64>().ok())
}

/// Parse the number of crashes from fuzzer stdout.
///
/// A single crash emits several finding-signal lines -- the sanitizer report,
/// the `SUMMARY:` line, and the artifact-save line -- so counting every line
/// that [`line_reports_finding`](hf_engine::progress::line_reports_finding)
/// matches would report one crash as two or more. Instead count distinct saved
/// artifacts: libFuzzer prints exactly one `Test unit written to <path>` per
/// saved finding, and the `crash-<hash>` filename token appears once per
/// artifact. When a finding is signalled but no per-artifact line is present
/// (e.g. honggfuzz naming a `SIG...` file), fall back to "at least one".
///
/// Like the production run parser, this does NOT count AFL++/honggfuzz periodic
/// status counters (`uniq crashes : N`, `Crashes : N`) as crashes -- doing so
/// marked every clean non-libFuzzer smoke run as `Failed`.
fn parse_crashes(stdout: &str) -> u32 {
    let artifacts = stdout
        .lines()
        .filter(|line| {
            let lower = line.to_ascii_lowercase();
            lower.contains("test unit written") || lower.contains("crash-")
        })
        .count();
    if artifacts > 0 {
        return u32::try_from(artifacts).unwrap_or(u32::MAX);
    }
    // A finding was reported (sanitizer/signal phrasing) but no per-artifact
    // line was emitted: report a single crash rather than zero.
    u32::from(
        stdout
            .lines()
            .any(hf_engine::progress::line_reports_finding),
    )
}

/// The source filename to write the harness to, by language. The extension
/// drives how the compiler front-end parses the file (C vs C++), so it must
/// match the harness language rather than always being `.c`.
fn source_filename(lang: TargetLanguage) -> &'static str {
    // Single source of truth on `TargetLanguage` (hf-core).
    lang.harness_filename()
}

/// Build the `bash -c` script that compiles a harness inside the sandbox.
///
/// `extra_flags` comes from the project's compile database and is therefore
/// untrusted, as are `source_name` and `output_name`, which derive from the
/// target symbol. Every one of them is shell-quoted here, which is the single
/// place quoting happens for this command. The compiler, its engine arguments,
/// and the `/work` prefix are values oxfuzz controls.
///
/// Project flags precede `-I{container_ws}` and the source so a project include
/// directory wins over the staged workspace root when both hold a header of the
/// same name.
fn compile_script(
    compiler: &str,
    args: &[String],
    extra_flags: &[String],
    container_ws: &str,
    source_name: &str,
    output_name: &str,
    project: &ProjectLinkInputs,
) -> String {
    compile_script_linking(
        compiler,
        args,
        extra_flags,
        container_ws,
        source_name,
        output_name,
        project,
        None,
    )
}

/// [`compile_script`] with one more object on the link line: `extra_object`,
/// an absolute path inside the sandbox, built by the caller's own script
/// before this one runs.
fn compile_script_linking(
    compiler: &str,
    args: &[String],
    extra_flags: &[String],
    container_ws: &str,
    source_name: &str,
    output_name: &str,
    project: &ProjectLinkInputs,
    extra_object: Option<&str>,
) -> String {
    let prefix = |flags: &[String]| {
        format!(
            "{compiler} {args} {quoted_flags} -I{container_ws}",
            args = args.join(" "),
            quoted_flags = flags
                .iter()
                .map(|flag| sh_quote(flag))
                .collect::<Vec<_>>()
                .join(" "),
        )
    };
    let source_q = sh_quote(source_name);
    let output_q = sh_quote(output_name);
    let harness_cpp = crate::project_sources::is_cpp_source(source_name);
    let split = project.language_split(extra_flags, harness_cpp);
    let (compile_prefix, foreign_prefix) = match &split {
        Some((own, foreign)) => (prefix(own), Some(prefix(foreign))),
        None => (prefix(extra_flags), None),
    };
    let foreign = foreign_prefix
        .as_deref()
        .map(|foreign| (foreign, harness_cpp));
    format!(
        "{precompile}{compile_prefix} {container_ws}/{source_q} {link_args}{extra} -o /tmp/{output_q} \
         && cp /tmp/{output_q} {container_ws}/{output_q} && chmod +x {container_ws}/{output_q}",
        precompile = project.precompile_script_with(&compile_prefix, foreign, container_ws),
        link_args = project.link_args_with(container_ws, split.as_ref().map(|_| harness_cpp)),
        extra = extra_object.map_or_else(String::new, |object| format!(" {object}")),
    )
}

/// Flags of a source-coverage build: debug info for line mapping, the
/// libFuzzer driver so the binary replays corpus files, and LLVM profile
/// instrumentation in place of any sanitizer.
const COVERAGE_BUILD_ARGS: [&str; 5] = [
    "-g",
    "-O1",
    "-fsanitize=fuzzer",
    "-fprofile-instr-generate",
    "-fcoverage-mapping",
];

/// C source linked into every coverage binary. The LLVM profile runtime
/// writes its counters when the process exits; a process a signal stops
/// writes nothing, so one crashing corpus input left an empty profile and a
/// report of 0% for a target the campaign had crashed inside. The handler
/// writes the profile first. [`COVERAGE_REPLAY_FLAGS`] keep libFuzzer from
/// replacing it, and `SIGTERM` is what `timeout` sends a hanging input.
const COVERAGE_FLUSH_SOURCE: [&str; 8] = [
    "#include <signal.h>",
    "#include <unistd.h>",
    "int __llvm_profile_write_file(void);",
    "static void oxfuzz_cov_flush(int sig) { (void)sig; __llvm_profile_write_file(); _exit(77); }",
    "__attribute__((constructor)) static void oxfuzz_cov_install(void) {",
    "  static const int sigs[] = {SIGSEGV, SIGBUS, SIGABRT, SIGILL, SIGFPE, SIGTERM};",
    "  for (unsigned i = 0; i < sizeof sigs / sizeof sigs[0]; i++) signal(sigs[i], oxfuzz_cov_flush);",
    "}",
];

/// Where a coverage build leaves the compiled [`COVERAGE_FLUSH_SOURCE`].
const COVERAGE_FLUSH_OBJECT: &str = "/tmp/oxfuzz_cov_flush.o";

/// libFuzzer flags of a coverage replay: the signals the flush handler of
/// [`COVERAGE_FLUSH_SOURCE`] catches are left to it.
const COVERAGE_REPLAY_FLAGS: &str = "-handle_segv=0 -handle_bus=0 -handle_abrt=0 -handle_ill=0 \
                                     -handle_fpe=0 -handle_term=0";

/// Corpus files one replay process executes. A process that ends early is
/// followed by one process per file of its group, so a crashing or hanging
/// input costs its group a second pass and nothing else.
const COVERAGE_REPLAY_GROUP: usize = 64;

/// Seconds a group of [`COVERAGE_REPLAY_GROUP`] files may run.
const COVERAGE_GROUP_TIMEOUT_SECS: u64 = 30;

/// Seconds one file may run when its group is replayed file by file.
const COVERAGE_FILE_TIMEOUT_SECS: u64 = 5;

/// Profiles after which the replay starts no further group. Every process
/// leaves one, and a corpus of crashing inputs runs one process per input:
/// without a limit a large binary's profiles could fill the disk within the
/// replay's time budget. What ran until then is what gets measured.
const COVERAGE_MAX_PROFILES: usize = 1024;

/// The script prefix that compiles [`COVERAGE_FLUSH_SOURCE`] to
/// [`COVERAGE_FLUSH_OBJECT`], ending in `&&`. It is C whatever the harness
/// language, compiled apart from the project so that no project flag applies
/// to it.
fn coverage_flush_object_script() -> String {
    let lines = COVERAGE_FLUSH_SOURCE
        .iter()
        .map(|line| sh_quote(line))
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        "printf '%s\\n' {lines} > /tmp/oxfuzz_cov_flush.c \
         && clang -O1 -c /tmp/oxfuzz_cov_flush.c -o {COVERAGE_FLUSH_OBJECT} && "
    )
}

/// The coverage build of a workspace with no recorded harness revision: every
/// C file of the current directory, as `output_name` there.
#[must_use]
pub fn standalone_coverage_build_script(output_name: &str) -> String {
    format!(
        "{flush}clang {args} *.c {COVERAGE_FLUSH_OBJECT} -o {output}",
        flush = coverage_flush_object_script(),
        args = COVERAGE_BUILD_ARGS.join(" "),
        output = sh_quote(output_name),
    )
}

/// The `sh` lines that run every file below `corpus` through the coverage
/// binary `binary` and leave one raw profile per process in `profile_dir`
/// (`<pid>.profraw`). Their exit status says nothing: the profiles are the
/// result, and the caller checks that one holds data.
///
/// Files run in groups of `COVERAGE_REPLAY_GROUP`; a group whose process
/// ends early (an input crashed it or it ran out of time) runs again one
/// file per process. No group starts once `COVERAGE_MAX_PROFILES` profiles
/// exist. An empty corpus still runs the binary's start-up once, so a harness
/// nobody has fuzzed yet measures as reached-nothing rather than as
/// unmeasurable.
#[must_use]
pub fn coverage_replay_script(binary: &str, corpus: &str, profile_dir: &str) -> String {
    coverage_replay_script_within(binary, corpus, profile_dir, COVERAGE_MAX_PROFILES)
}

/// [`coverage_replay_script`] that starts no group once `max_profiles`
/// profiles exist.
fn coverage_replay_script_within(
    binary: &str,
    corpus: &str,
    profile_dir: &str,
    max_profiles: usize,
) -> String {
    // Status 255 is the one that makes xargs stop instead of going on to the
    // next group.
    let each_group = format!(
        "[ \"$(ls {quoted_dir} | wc -l)\" -lt {max_profiles} ] || exit 255; \
         timeout {COVERAGE_GROUP_TIMEOUT_SECS} \"$0\" {COVERAGE_REPLAY_FLAGS} \"$@\" \
         >/dev/null 2>&1 || for f in \"$@\"; do timeout {COVERAGE_FILE_TIMEOUT_SECS} \"$0\" \
         {COVERAGE_REPLAY_FLAGS} \"$f\" >/dev/null 2>&1; done; true",
        quoted_dir = sh_quote(profile_dir),
    );
    let profile = sh_quote(&format!("{profile_dir}/%p.profraw"));
    let binary = sh_quote(binary);
    format!(
        "find {corpus} -type f -print0 2>/dev/null | sort -z \
         | LLVM_PROFILE_FILE={profile} xargs -0 -r -n {COVERAGE_REPLAY_GROUP} sh -c {each_group} \
         {binary} 2>/dev/null; \
         ls {profile_dir}/*.profraw >/dev/null 2>&1 \
         || LLVM_PROFILE_FILE={profile} timeout {COVERAGE_GROUP_TIMEOUT_SECS} {binary} -runs=0 \
         {COVERAGE_REPLAY_FLAGS} >/dev/null 2>&1; true",
        corpus = sh_quote(corpus),
        each_group = sh_quote(&each_group),
        profile_dir = sh_quote(profile_dir),
    )
}

/// The `bash -c` script that builds a source-coverage binary of a C or C++
/// harness revision as `/work/{output_name}`.
///
/// It compiles what the revision's fuzzing build compiled -- the same harness
/// source, the same project flags (include directories, defines from the
/// compile database), and the same project translation units linked under
/// renamed `main`s -- with clang, the libFuzzer driver, and profile
/// instrumentation instead of the engine compiler and sanitizer. A real
/// project (generated `config.h`, several programs with their own `main`)
/// therefore builds for coverage exactly when it built for fuzzing.
///
/// `None` for languages without an LLVM source-coverage build, and for a
/// harness that owns its input loop (AFL++ persistent mode, or a project's
/// own `HF_ITER` harness), which owns `main` and cannot link the libFuzzer
/// driver.
#[must_use]
pub fn coverage_build_script(
    harness: &Harness,
    workspace: &Path,
    output_name: &str,
) -> Option<String> {
    let compiler = match harness.language {
        TargetLanguage::C => "clang",
        TargetLanguage::Cpp => "clang++",
        _ => return None,
    };
    if crate::persistent::owns_input_loop(&harness.source) {
        return None;
    }
    let source_name = source_filename(harness.language);
    let args: Vec<String> = COVERAGE_BUILD_ARGS.iter().map(|&a| a.to_owned()).collect();
    let build = compile_script_linking(
        compiler,
        &args,
        &harness.build_cmd.extra_flags,
        "/work",
        source_name,
        output_name,
        &ProjectLinkInputs::collect(workspace, &[source_name]),
        Some(COVERAGE_FLUSH_OBJECT),
    );
    Some(format!("{}{build}", coverage_flush_object_script()))
}

/// The `bash -c` script that builds a C or C++ harness revision again, in
/// `workspace` mounted at `/work`, as `/work/{output_name}`: the revision's
/// own compiler, engine arguments and project flags, with the project units
/// and renamed program `main`s of the tree as it stands in `workspace` now.
///
/// A fix verification builds the patched tree with it, so a project that
/// keeps its code in subdirectories or ships programs with their own `main`
/// builds for the proof exactly when it built for fuzzing.
///
/// `None` for a language whose build is not a C or C++ compiler line.
#[must_use]
pub fn rebuild_script(harness: &Harness, workspace: &Path, output_name: &str) -> Option<String> {
    if !matches!(harness.language, TargetLanguage::C | TargetLanguage::Cpp) {
        return None;
    }
    let source_name = source_filename(harness.language);
    Some(compile_script(
        &harness.build_cmd.compiler,
        &harness.build_cmd.args,
        &harness.build_cmd.extra_flags,
        "/work",
        source_name,
        output_name,
        &ProjectLinkInputs::collect(workspace, &[source_name]),
    ))
}

/// The shell command a reproduction bundle documents: the harness build of
/// `language` -- `compiler` and `args` with the revision's project flags, its
/// linked project units, renamed program `main`s and system libraries --
/// rooted at the bundle directory instead of the sandbox's `/work`.
///
/// `None` for a language whose build is not a C or C++ compiler line.
#[must_use]
pub fn repro_build_script(
    language: TargetLanguage,
    extra_flags: &[String],
    workspace: &Path,
    compiler: &str,
    args: &[String],
    output_name: &str,
) -> Option<String> {
    if !matches!(language, TargetLanguage::C | TargetLanguage::Cpp) {
        return None;
    }
    let source_name = source_filename(language);
    let flags: Vec<String> = extra_flags
        .iter()
        .map(|flag| rooted_at_bundle(flag))
        .collect();
    Some(compile_script(
        compiler,
        args,
        &flags,
        ".",
        source_name,
        output_name,
        &ProjectLinkInputs::collect(workspace, &[source_name]),
    ))
}

/// Flag prefixes whose remainder is a filesystem path.
const PATH_FLAG_PREFIXES: [&str; 8] = [
    "-I",
    "-isystem",
    "-iquote",
    "-idirafter",
    "-include",
    "-imacros",
    "-L",
    "-F",
];

/// A project flag with each path under the sandbox workspace `/work` rooted
/// at `.` instead.
///
/// Only a path that starts at `/work` is rewritten: at the start of the flag,
/// directly after a path flag (`-I/work/include`), or after a separator inside
/// a define or a linker option (`-DSRC="/work/src"`, `-Wl,-rpath,/work/lib`).
/// A longer path that merely contains the component, such as
/// `-DDATA_DIR="/srv/work/data"` or `-I/opt/work/inc`, is left as written.
fn rooted_at_bundle(flag: &str) -> String {
    const ROOT: &str = "/work";
    let mut out = String::with_capacity(flag.len());
    let mut rest = flag;
    while let Some(at) = rest.find(ROOT) {
        let before = &flag[..flag.len() - rest.len() + at];
        let after = &rest[at + ROOT.len()..];
        let starts_a_path = before.is_empty()
            || PATH_FLAG_PREFIXES.contains(&before)
            || before.ends_with(['=', '"', '\'', ',', ':']);
        let ends_the_component = after.is_empty() || after.starts_with(['/', '"', '\'', ',', ':']);
        out.push_str(&rest[..at]);
        out.push_str(if starts_a_path && ends_the_component {
            "."
        } else {
            ROOT
        });
        rest = after;
    }
    out.push_str(rest);
    out
}

/// Explicit context sections for an analysis-conditioned draft.
#[derive(Default, Clone, Copy)]
pub struct HarnessDraftContext<'a> {
    /// Retrieved project examples.
    pub related: &'a [RelatedContext],
    /// Validated project build flags.
    pub build: Option<&'a BuildContext>,
    /// Previously promoted project harnesses.
    pub examples: &'a [hf_prompt::AcceptedExample],
    /// Exact analysis section already retained by the service before dispatch.
    pub analysis: Option<&'a str>,
    /// Exact target-definition section already retained by the service before
    /// dispatch (`hf_prompt::render_target_source_section`).
    pub target_source: Option<&'a str>,
}

/// The first compiler error of a build that failed in the project's own
/// code, or `None` when a failing translation unit is the harness.
///
/// `diagnostics` is compiler output; `harness_file` is the harness source's
/// file name (`harness.c`). An error belongs to the translation unit at the
/// root of its `In file included from` chain, or to its own file when there
/// is no chain. When no failing unit is the harness, no edit to the harness
/// can make the build pass: the project needs its own build configured, for
/// example to generate `config.h`. Spending model repairs on it only repeats
/// the same error.
#[must_use]
pub fn project_build_failure(diagnostics: &str, harness_file: &str) -> Option<String> {
    let is_harness = |path: &str| {
        path.rsplit('/')
            .next()
            .is_some_and(|name| name == harness_file)
    };
    let mut chain_root: Option<&str> = None;
    let mut first_project_error: Option<&str> = None;
    for line in diagnostics.lines() {
        let line = line.trim();
        // A linker diagnostic names the unit before `:(`, as in
        // `tif_lzma.c:(.text+0x1f4): undefined reference to ...`. It carries
        // no `error:` marker, so it is matched by what it reports.
        if line.contains("undefined reference to") || line.contains("multiple definition of") {
            let located = line.strip_prefix("/usr/bin/ld: ").unwrap_or(line);
            let unit = located.split(":(").next().unwrap_or("");
            if is_harness(unit) {
                return None;
            }
            // The engine's runtime asks for the entry point, and only the
            // harness defines it (a C++ draft without `extern "C"` does not),
            // so this line says nothing about the project.
            if located.contains("undefined reference to `LLVMFuzzerTestOneInput'") {
                continue;
            }
            first_project_error.get_or_insert(located);
            continue;
        }
        // The driver's closing summary of a failed link names no unit.
        if line.contains("error: linker command failed") {
            continue;
        }
        if let Some(rest) = line.strip_prefix("In file included from ") {
            if chain_root.is_none() {
                chain_root = rest.split(':').next();
            }
            continue;
        }
        let is_error = line.contains(": error:") || line.contains(": fatal error:");
        if !is_error {
            continue;
        }
        let file = line.split(':').next().unwrap_or("");
        let unit = chain_root.take().unwrap_or(file);
        if is_harness(unit) {
            return None;
        }
        first_project_error.get_or_insert(line);
    }
    first_project_error.map(str::to_owned)
}

/// Draft with explicit persisted semantic context for either supported harness flavor.
///
/// # Errors
/// Returns unsupported-flavor, provider, extraction, and build-configuration errors.
pub async fn draft_analyzed(
    target: &TargetCandidate,
    engine: EngineKind,
    context: &HarnessDraftContext<'_>,
    sanitizer: hf_core::target::Sanitizer,
    persistent: bool,
    llm: Box<dyn LlmProvider>,
) -> Result<HarnessDraft, ClassifiedError> {
    let mut prompt = if persistent {
        crate::persistent::require_persistent_support(engine, target.language)?;
        hf_prompt::render_persistent_harness_prompt_with_examples(
            target,
            context.related,
            context.build,
            context.examples,
            &persistent_prompt_skeleton(target),
        )
    } else {
        render_harness_prompt_with_examples(
            target,
            engine,
            context.related,
            context.build,
            context.examples,
        )
    };
    if let Some(section) = context.analysis {
        prompt.push_str(section);
    }
    if let Some(section) = context.target_source {
        prompt.push_str(section);
    }
    let evidence = revision_context(target, context);
    complete_draft(target, engine, prompt, &evidence, sanitizer, llm).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use hf_core::provider::{
        ChatResponse, ChatStreamResponse, FinishReason, ProviderError, ProviderMetadata,
    };
    use hf_core::target::{InputSurface, SourceLocation, TargetKind};
    use hf_core::types::TokenUsage;
    use hf_test_utils::mock_provider::MockProvider;
    use std::sync::{Arc, Mutex};

    #[test]
    fn only_a_sandbox_root_path_is_rewritten_for_the_bundle() {
        for (flag, expected) in [
            ("-I/work/include", "-I./include"),
            ("-I/work", "-I."),
            ("-isystem/work/vendor", "-isystem./vendor"),
            ("/work/ext/a.h", "./ext/a.h"),
            ("/work", "."),
            (
                "-DDATA_DIR=\"/srv/work/data\"",
                "-DDATA_DIR=\"/srv/work/data\"",
            ),
            ("-DROOT=/srv/work", "-DROOT=/srv/work"),
            ("-I/opt/work/inc", "-I/opt/work/inc"),
            ("-I/workspace/inc", "-I/workspace/inc"),
            ("-DSRC=\"/work/src\"", "-DSRC=\"./src\""),
            ("-DROOT=/work", "-DROOT=."),
            ("-Wl,-rpath,/work/lib", "-Wl,-rpath,./lib"),
            ("-DPATHS=/work/a:/work/b", "-DPATHS=./a:./b"),
        ] {
            assert_eq!(rooted_at_bundle(flag), expected, "{flag}");
        }
    }

    /// Bounded smoke-fuzz duration, in seconds (tests exercise the command
    /// construction paths; the production service resolves its own budget).
    const SMOKE_SECS: u64 = 60;

    /// Test-local default-options form of the production
    /// `try_compile_with_options` (the removed public wrapper's behavior).
    async fn try_compile(
        harness: Harness,
        rt: &dyn RuntimeAdapter,
        workspace: &Path,
    ) -> Result<CompileResult, ClassifiedError> {
        try_compile_with_options(
            harness,
            rt,
            workspace,
            &hf_core::runtime::SandboxOptions::default(),
        )
        .await
    }

    #[test]
    fn a_missing_package_is_named_and_a_missing_file_is_not_one() {
        assert_eq!(
            super::missing_js_package("Error: Cannot find module 'jszip'\nRequire stack:"),
            Some("jszip")
        );
        assert_eq!(
            super::missing_js_package("Cannot find package '@a/b' imported from /work/x.js"),
            Some("@a/b")
        );
        for own in [
            "Cannot find module './lib'",
            "Cannot find module '/work/x'",
            "ok",
        ] {
            assert_eq!(super::missing_js_package(own), None, "{own}");
        }
    }

    #[test]
    fn a_failure_in_project_code_is_told_apart_from_a_harness_error() {
        // libxml2 before it is configured: every unit that includes its
        // public headers fails on the generated `xmlversion.h`. Two model
        // repairs were spent rewriting a harness that was never the problem.
        let project = "In file included from /work/example/gjobread.c:23:\n\
                       /work/include/libxml/xmlmemory.h:16:10: fatal error: 'libxml/xmlversion.h' file not found\n\
                       1 error generated.\n";
        assert_eq!(
            project_build_failure(project, "harness.c").as_deref(),
            Some("/work/include/libxml/xmlmemory.h:16:10: fatal error: 'libxml/xmlversion.h' file not found")
        );
        let own = "/work/src/pkt.c:4:10: fatal error: 'config.h' file not found\n";
        assert!(project_build_failure(own, "harness.c").is_some());

        // The harness is a failing unit: directly, or through a header it includes.
        let harness = "/work/harness.c:7:5: error: call to undeclared function 'parse'\n";
        assert_eq!(project_build_failure(harness, "harness.c"), None);
        let through = "In file included from /work/harness.c:3:\n\
                       /work/include/a.h:9:10: fatal error: 'b.h' file not found\n";
        assert_eq!(project_build_failure(through, "harness.c"), None);
        let both = format!("{project}{harness}");
        assert_eq!(project_build_failure(&both, "harness.c"), None);

        // Warnings and linker output are not compile errors in project code.
        assert_eq!(
            project_build_failure(
                "/work/a.c:1:1: warning: unused\nld: undefined symbol",
                "harness.c"
            ),
            None
        );
    }

    #[test]
    fn a_link_failure_is_attributed_to_the_unit_with_the_unresolved_symbol() {
        // LibTIFF 4.0.4: the project's codecs call liblzma. The only `error:`
        // line was clang's summary, reported as the project failure, which
        // hid the symbol that was missing.
        let project = "/usr/bin/ld: /tmp/tif_lzma-1a2b.o: in function `LZMADecode':\n\
                       tif_lzma.c:(.text.LZMADecode+0x1f4): undefined reference to `lzma_code'\n\
                       clang: error: linker command failed with exit code 1 (use -v to see invocation)\n";
        assert_eq!(
            project_build_failure(project, "harness.c").as_deref(),
            Some("tif_lzma.c:(.text.LZMADecode+0x1f4): undefined reference to `lzma_code'")
        );
        let duplicate = "/usr/bin/ld: /tmp/tif_win32-9f.o: in function `TIFFOpen':\n\
                         tif_win32.c:(.text+0x0): multiple definition of `TIFFOpen'; /tmp/tif_unix-3c.o:tif_unix.c:(.text+0x0): first defined here\n\
                         clang: error: linker command failed with exit code 1\n";
        assert!(project_build_failure(duplicate, "harness.c")
            .is_some_and(|line| line.contains("multiple definition of `TIFFOpen'")));

        // The harness calls something no unit defines: the model can repair
        // that, so it is not a project failure.
        let harness = "/usr/bin/ld: /tmp/harness-77.o: in function `LLVMFuzzerTestOneInput':\n\
                       harness.c:(.text+0x40): undefined reference to `TIFFReadFromMemory'\n\
                       clang: error: linker command failed with exit code 1\n";
        assert_eq!(project_build_failure(harness, "harness.c"), None);
        // A C++ draft without `extern "C"` leaves the engine's entry point
        // unresolved in the engine's runtime. Only the harness defines that
        // symbol, so it is the harness's to repair, not a project failure.
        let entry = "/usr/bin/ld: /usr/lib/llvm-18/lib/clang/18/lib/linux/libclang_rt.fuzzer-aarch64.a(FuzzerMain.cpp.o): in function `main':\n\
                     (.text.main+0x14): undefined reference to `LLVMFuzzerTestOneInput'\n\
                     clang++: error: linker command failed with exit code 1 (use -v to see invocation)\n";
        assert_eq!(project_build_failure(entry, "harness.cc"), None);
        // A project symbol missing beside it is still the project's failure.
        let both = format!(
            "tif_lzma.c:(.text.LZMADecode+0x1f4): undefined reference to `lzma_code'\n{entry}"
        );
        assert!(project_build_failure(&both, "harness.cc")
            .is_some_and(|line| line.contains("lzma_code")));
        // A bare summary names no unit; repair stays available.
        assert_eq!(
            project_build_failure(
                "clang: error: linker command failed with exit code 1\n",
                "harness.c"
            ),
            None
        );
    }

    #[test]
    fn a_smoke_failure_excerpt_keeps_the_end_without_terminal_codes() {
        // AFL++ prints a long colored banner and its abort reason last; a
        // head-first cut dropped the reason and kept the escape codes.
        let banner = "\u{1b}[1;92m[+] \u{1b}[0mbanner line\n".repeat(200);
        let output = format!(
            "{banner}\u{1b}[1;91m[-] PROGRAM ABORT : \u{1b}[0mWe need at least one valid input seed that does not crash!"
        );
        let excerpt = smoke_failure_excerpt(&output);
        assert!(
            excerpt.ends_with("We need at least one valid input seed that does not crash!"),
            "{excerpt}"
        );
        assert!(!excerpt.contains('\u{1b}'), "{excerpt}");
        assert!(
            excerpt.starts_with("..."),
            "a cut excerpt says so: {excerpt}"
        );
        assert!(excerpt.chars().count() <= SMOKE_FAILURE_OUTPUT_CHARS + 3);

        assert_eq!(
            smoke_failure_excerpt("short \u{1b}[0moutput"),
            "short output"
        );
    }

    #[test]
    fn a_call_in_a_body_counts_but_a_prototype_or_comment_does_not() {
        let prototype = "int parse(const char *);\nint f(void) { return 0; }";
        assert!(!source_calls_symbol(prototype, "parse"));
        let commented = "int parse(int);\nint f(void) { /* parse(1); */ // parse(2);\n return 0; }";
        assert!(!source_calls_symbol(commented, "parse"));
        let literal = "int f(void) { const char *s = \"parse(1)\"; return s[0]; }";
        assert!(!source_calls_symbol(literal, "parse"));
        let longer = "int f(void) { return reparse(1) + parse_all(2); }";
        assert!(!source_calls_symbol(longer, "parse"));
        let called = "int parse(int);\nint f(void) { return parse (1); }";
        assert!(source_calls_symbol(called, "parse"));
        assert!(source_calls_symbol(
            "int f() { return ns::parse(1); }",
            "src/a.cc::ns::parse"
        ));
    }

    #[test]
    fn a_copied_target_definition_is_detected_but_a_call_or_prototype_is_not() {
        for defined in [
            "int ring_sum(const char *d, size_t n) { return n; }",
            "static int ring_sum(const char *d, size_t n)\n{\n  return n;\n}",
            "namespace copy { int ring_sum(int n) noexcept { return n; } }",
            "struct S { int ring_sum(int n) const { return n; } };",
            "#define ring_sum(d, n) 0\nint f(void) { return ring_sum(0, 0); }",
            "#  define ring_sum other",
        ] {
            assert!(source_defines_symbol(defined, "ring_sum"), "{defined}");
        }
        for not_defined in [
            "int ring_sum(const char *d, size_t n);",
            "int f(void) { return ring_sum(0, 0); }",
            "int f(void) { if (ring_sum(0, 0)) { return 1; } return 0; }",
            "int f(void) { while (ring_sum(0, 0) > 1) { break; } return 0; }",
            "/* int ring_sum(int n) { return n; } */ int ring_sum(int);",
            "const char *s = \"int ring_sum(int n) { return n; }\";",
            "int my_ring_sum(int n) { return n; }",
            "#define ring_sum_limit 4",
        ] {
            assert!(
                !source_defines_symbol(not_defined, "ring_sum"),
                "{not_defined}"
            );
        }
    }

    #[test]
    fn a_smoke_run_with_no_fuzzer_activity_is_repairable() {
        let error = ClassifiedError::Harness(format!(
            "{SMOKE_NO_ACTIVITY}; output: [!] Define LLVMFuzzerTestOneInput"
        ));
        let diagnostics = repairable_smoke_failure(&error).expect("repairable");
        assert!(
            diagnostics.contains("Define LLVMFuzzerTestOneInput"),
            "{diagnostics}"
        );
    }

    #[test]
    fn a_hung_smoke_run_is_repairable() {
        let error = ClassifiedError::Harness(SMOKE_WALL_CLOCK_EXPIRED.to_owned());
        assert!(repairable_smoke_failure(&error).is_some());
    }

    #[test]
    fn other_smoke_errors_are_not_repairable() {
        // Path, staging, and configuration errors are not harness-source
        // defects; a rewrite cannot fix them.
        for error in [
            ClassifiedError::Harness("smoke fuzz: execution was cancelled".to_owned()),
            ClassifiedError::Harness(
                "smoke fuzz: run configuration does not identify the active harness".to_owned(),
            ),
            ClassifiedError::Validation(format!("{SMOKE_NO_ACTIVITY}; output: spoofed")),
            ClassifiedError::Sandbox("docker unavailable".to_owned()),
        ] {
            assert!(repairable_smoke_failure(&error).is_none(), "{error}");
        }
    }

    #[test]
    fn compile_script_places_project_flags_before_the_source() {
        let script = compile_script(
            "clang",
            &["-fsanitize=fuzzer".to_owned()],
            &["-I/work/include".to_owned(), "-DA=1".to_owned()],
            "/work",
            "harness.c",
            "fuzz_p",
            &ProjectLinkInputs::default(),
        );
        let flags_at = script.find("-I/work/include").unwrap();
        let source_at = script.find("/work/'harness.c'").unwrap();
        assert!(
            flags_at < source_at,
            "flags must precede the source: {script}"
        );
    }

    #[test]
    fn compile_script_quotes_project_flags() {
        // Flags originate in the untrusted project's compile database. Even
        // though the allowlist rejects this token, the script must not depend
        // on that.
        let script = compile_script(
            "clang",
            &[],
            &["-DEVIL=$(touch /tmp/pwned)".to_owned()],
            "/work",
            "harness.c",
            "fuzz_p",
            &ProjectLinkInputs::default(),
        );
        assert!(
            script.contains("'-DEVIL=$(touch /tmp/pwned)'"),
            "flag not quoted: {script}"
        );
    }

    #[test]
    fn compile_script_links_a_project_main_under_a_renamed_symbol() {
        // A project unit that defines `main` would collide with the engine
        // driver's `main`; it is compiled first, alone, with the same compiler,
        // arguments, and flags, and its object enters the link through the
        // archive of project programs.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("cli.c"), "int main(void){return 0;}").unwrap();
        std::fs::write(dir.path().join("lib.c"), "int parse(int x){return x;}").unwrap();
        let project = ProjectLinkInputs::collect(dir.path(), &["harness.c"]);

        let script = compile_script(
            "clang",
            &["-fsanitize=fuzzer".to_owned()],
            &["-DA=1".to_owned()],
            "/work",
            "harness.c",
            "fuzz_p",
            &project,
        );

        assert!(
            script.starts_with(
                "clang -fsanitize=fuzzer '-DA=1' -I/work -Dmain=oxfuzz_project_main_0 \
                 -c /work/'cli.c' -o /tmp/oxfuzz_project_main_0.o && \
                 rm -f /tmp/oxfuzz_project_programs.a && \
                 ar rcs /tmp/oxfuzz_project_programs.a /tmp/oxfuzz_project_main_0.o && \
                 clang -fsanitize=fuzzer '-DA=1' -I/work /work/'harness.c' /work/'lib.c' \
                 /tmp/oxfuzz_project_programs.a -o /tmp/'fuzz_p'"
            ),
            "{script}"
        );
    }

    #[test]
    fn a_rebuild_links_project_units_in_subdirectories() {
        // honggfuzz's badcode example keeps `output()` in `targets/badcode1.c`
        // beside its own `main`. A rebuild that compiled only top-level files
        // could not link the harness, and a correct fix was reported as a
        // build failure.
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("targets")).unwrap();
        std::fs::write(
            dir.path().join("targets/badcode1.c"),
            "int output(char *f){return 0;}\nint main(int c, char **v){return output(v[1]);}\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("harness.c"), "int output(char *f);").unwrap();
        let harness = Harness {
            id: uuid::Uuid::nil(),
            target_id: uuid::Uuid::nil(),
            engine: EngineKind::Honggfuzz,
            source: String::new(),
            language: TargetLanguage::C,
            build_cmd: BuildCommand {
                compiler: "hfuzz-clang".to_owned(),
                args: vec!["-fsanitize=address".to_owned()],
                output: PathBuf::from("/host/workspace/fuzz_output"),
                extra_flags: Vec::new(),
            },
            sanitizer: hf_core::target::Sanitizer::Address,
            status: hf_core::harness::HarnessStatus::Promoted,
            smoke_run: None,
            cmplog: None,
            custom_mutator: None,
        };

        let script = rebuild_script(&harness, dir.path(), "fuzz_output").unwrap();

        assert!(
            script.contains("hfuzz-clang -fsanitize=address"),
            "{script}"
        );
        assert!(script.contains("/work/'harness.c'"), "{script}");
        assert!(script.contains("targets/badcode1.c"), "{script}");
        assert!(
            script.ends_with(
                "cp /tmp/'fuzz_output' /work/'fuzz_output' && chmod +x /work/'fuzz_output'"
            ),
            "{script}"
        );
        let rust = Harness {
            language: TargetLanguage::Rust,
            ..harness
        };
        assert!(rebuild_script(&rust, dir.path(), "fuzz_output").is_none());
    }

    #[test]
    fn a_cpp_standard_reaches_only_the_cpp_unit_of_a_c_harness() {
        // inih: `cpp/INIReader.cpp` compiles with `-std=c++11` next to the C
        // library `ini.c`. One `clang -std=c++11 harness.c ...` command
        // failed: "invalid argument '-std=c++11' not allowed with 'C'".
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("ini.c"), "int ini_parse(void){return 0;}").unwrap();
        std::fs::create_dir(dir.path().join("cpp")).unwrap();
        std::fs::write(
            dir.path().join("cpp/INIReader.cpp"),
            "int reader(){return 0;}",
        )
        .unwrap();
        let project = ProjectLinkInputs::collect(dir.path(), &["harness.c"]);

        let script = compile_script(
            "clang",
            &["-fsanitize=fuzzer".to_owned()],
            &["-DA=1".to_owned(), "-std=c++11".to_owned()],
            "/work",
            "harness.c",
            "fuzz_p",
            &project,
        );

        assert!(
            script.starts_with(
                "clang -fsanitize=fuzzer '-DA=1' '-std=c++11' -I/work \
                 -c /work/'cpp/INIReader.cpp' -o /tmp/oxfuzz_project_unit_0.o && \
                 clang -fsanitize=fuzzer '-DA=1' -I/work /work/'harness.c' \
                 /tmp/oxfuzz_project_unit_0.o /work/'ini.c' -Wl,--as-needed -lstdc++ \
                 -o /tmp/'fuzz_p'"
            ),
            "{script}"
        );
    }

    #[test]
    fn a_c_standard_is_kept_from_the_cpp_unit_of_a_c_harness() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("lib.c"), "int lib(void){return 0;}").unwrap();
        std::fs::write(dir.path().join("stream.cxx"), "int s(){return 0;}").unwrap();
        let project = ProjectLinkInputs::collect(dir.path(), &["harness.c"]);

        let script = compile_script(
            "clang",
            &[],
            &["-std=c99".to_owned()],
            "/work",
            "harness.c",
            "fuzz_p",
            &project,
        );

        assert!(
            script.starts_with(
                "clang   -I/work -c /work/'stream.cxx' -o /tmp/oxfuzz_project_unit_0.o && \
                 clang  '-std=c99' -I/work /work/'harness.c' /work/'lib.c' \
                 /tmp/oxfuzz_project_unit_0.o"
            ),
            "{script}"
        );
    }

    #[test]
    fn a_c_unit_of_a_cpp_harness_compiles_as_c() {
        // `clang++` compiles a `.c` input as C++ (deprecated, and C code
        // such as an implicit `void *` conversion does not compile as C++).
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("lib.c"), "int lib(void){return 0;}").unwrap();
        std::fs::write(dir.path().join("wrap.cpp"), "int w(){return 0;}").unwrap();
        let project = ProjectLinkInputs::collect(dir.path(), &["harness.cc"]);

        let script = compile_script(
            "clang++",
            &[],
            &["-std=c++17".to_owned()],
            "/work",
            "harness.cc",
            "fuzz_p",
            &project,
        );

        assert!(
            script.starts_with(
                "clang++   -I/work -x c -c /work/'lib.c' -o /tmp/oxfuzz_project_unit_0.o && \
                 clang++  '-std=c++17' -I/work /work/'harness.cc' \
                 /tmp/oxfuzz_project_unit_0.o /work/'wrap.cpp'"
            ),
            "{script}"
        );
    }

    #[test]
    fn a_single_language_link_keeps_one_command() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("lib.c"), "int lib(void){return 0;}").unwrap();
        let project = ProjectLinkInputs::collect(dir.path(), &["harness.c"]);
        let script = compile_script(
            "clang",
            &[],
            &["-std=c11".to_owned()],
            "/work",
            "harness.c",
            "fuzz_p",
            &project,
        );
        assert!(
            script.starts_with("clang  '-std=c11' -I/work /work/'harness.c' /work/'lib.c' -o"),
            "{script}"
        );
    }

    #[test]
    fn compile_script_without_project_flags_matches_the_plain_build() {
        // A project with no compile database must compile exactly as before.
        let script = compile_script(
            "clang",
            &["-g".to_owned()],
            &[],
            "/work",
            "harness.c",
            "fuzz_p",
            &ProjectLinkInputs::default(),
        );
        assert!(
            script.contains("clang -g  -I/work /work/'harness.c'"),
            "{script}"
        );
    }

    fn sample_target() -> TargetCandidate {
        TargetCandidate {
            id: uuid::Uuid::nil(),
            project_root: PathBuf::from("/proj"),
            language: TargetLanguage::C,
            symbol: "parse_header".to_owned(),
            kind: TargetKind::Parser,
            location: SourceLocation {
                file: PathBuf::from("src/parse.c"),
                line: 1,
                col: 1,
                end_line: None,
                end_col: None,
            },
            signature: Some("int parse_header(const uint8_t*, size_t)".to_owned()),
            input_surface: InputSurface::Bytes,
            complexity: 3,
            fit_score: 0.5,
            sanitizers: Vec::new(),
            rationale: String::new(),
            reachable_functions: Vec::new(),
            accumulated_complexity: 3,
        }
    }

    const UNDECLARED: &str = "#include <stdint.h>\n#include <stddef.h>\n\nint LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n    parse_header(data, size);\n    return 0;\n}\n";
    const DECLARED: &str = "#include <stdint.h>\n#include <stddef.h>\n\nint parse_header(const uint8_t *data, size_t size);\n\nint LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n    parse_header(data, size);\n    return 0;\n}\n";

    #[test]
    fn an_undeclared_target_call_is_detected_only_when_nothing_declares_it() {
        let target = sample_target();
        assert!(target_call_lacks_declaration(UNDECLARED, &target));
        assert!(!target_call_lacks_declaration(DECLARED, &target));
        // A project header may declare it.
        let with_header = UNDECLARED.replace("#include <stddef.h>", "#include \"parse.h\"");
        assert!(!target_call_lacks_declaration(&with_header, &target));
        // A longer identifier that merely contains the symbol is not a declaration.
        let lookalike = UNDECLARED.replace(
            "int LLVMFuzzerTestOneInput",
            "int parse_header_v2(void);\nint LLVMFuzzerTestOneInput",
        );
        assert!(target_call_lacks_declaration(&lookalike, &target));
        // C++ mangles and overloads; only C drafts are checked.
        let mut cpp = sample_target();
        cpp.language = TargetLanguage::Cpp;
        assert!(!target_call_lacks_declaration(UNDECLARED, &cpp));
    }

    #[tokio::test]
    async fn a_draft_that_calls_the_target_undeclared_gets_one_correction() {
        let target = sample_target();
        let llm = MockProvider::fixed(format!("```c\n{DECLARED}```"));
        let source = declare_target_if_missing(
            &target,
            EngineKind::LibFuzzer,
            UNDECLARED.to_owned(),
            "",
            &llm,
        )
        .await;
        assert_eq!(source, DECLARED);
    }

    #[tokio::test]
    async fn a_correction_that_drops_the_target_call_is_not_accepted() {
        let target = sample_target();
        let seen = Arc::new(Mutex::new(String::new()));
        // This provider answers with a harness that never calls the target.
        let llm = CaptureProvider {
            seen: Arc::clone(&seen),
        };
        let source = declare_target_if_missing(
            &target,
            EngineKind::LibFuzzer,
            UNDECLARED.to_owned(),
            "",
            &llm,
        )
        .await;
        assert_eq!(source, UNDECLARED);
        let prompt = seen.lock().expect("capture lock").clone();
        assert!(
            prompt.contains("call to undeclared function 'parse_header'"),
            "{prompt}"
        );
        // A draft that already declares the target costs no extra model call.
        seen.lock().expect("capture lock").clear();
        let untouched = declare_target_if_missing(
            &target,
            EngineKind::LibFuzzer,
            DECLARED.to_owned(),
            "",
            &llm,
        )
        .await;
        assert_eq!(untouched, DECLARED);
        assert!(seen.lock().expect("capture lock").is_empty());
    }

    #[tokio::test]
    async fn repair_extracts_corrected_source_from_fenced_block() {
        let target = sample_target();
        // The model returns a corrected harness in a fenced block.
        let llm = MockProvider::fixed(
            "Here is the fix:\n```c\nint LLVMFuzzerTestOneInput(const uint8_t *d, size_t n){return 0;}\n```",
        );
        let draft = repair(
            &target,
            EngineKind::LibFuzzer,
            "int LLVMFuzzerTestOneInput(){ frobnicate(); }",
            "error: implicit declaration of function 'frobnicate'",
            &HarnessDraftContext::default(),
            hf_core::target::Sanitizer::Address,
            Box::new(llm),
        )
        .await
        .expect("repair should succeed");
        assert!(draft
            .source
            .contains("LLVMFuzzerTestOneInput(const uint8_t"));
        assert_eq!(draft.rationale, "repair");
    }

    /// A repair that cannot see the target's header or its callers knows less
    /// than the draft it corrects.
    #[tokio::test]
    async fn repair_and_refine_carry_the_evidence_of_the_draft() {
        let target = sample_target();
        let build = BuildContext {
            defines: vec!["HAVE_CONFIG_H".to_owned()],
            ..BuildContext::default()
        };
        let context = HarnessDraftContext {
            build: Some(&build),
            analysis: Some("\n\nANALYSIS SECTION"),
            target_source: Some("\n\nTARGET AND CALLERS"),
            ..HarnessDraftContext::default()
        };
        let current = "int main(void) { while (__AFL_LOOP(100)) { } return 0; }";
        for source in [current, "int LLVMFuzzerTestOneInput(void);"] {
            let seen = Arc::new(Mutex::new(String::new()));
            let capture = || {
                Box::new(PersistentCaptureProvider {
                    seen: Arc::clone(&seen),
                })
            };
            repair(
                &target,
                EngineKind::AflPlusPlus,
                source,
                "error: unknown type name",
                &context,
                hf_core::target::Sanitizer::Address,
                capture(),
            )
            .await
            .unwrap();
            let repaired = seen.lock().unwrap().clone();
            refine(
                &target,
                EngineKind::AflPlusPlus,
                source,
                &["decode_frame".to_owned()],
                &context,
                hf_core::target::Sanitizer::Address,
                capture(),
            )
            .await
            .unwrap();
            let refined = seen.lock().unwrap().clone();
            for prompt in [repaired, refined] {
                for section in ["HAVE_CONFIG_H", "ANALYSIS SECTION", "TARGET AND CALLERS"] {
                    assert!(prompt.contains(section), "{section}: {prompt}");
                }
            }
        }
    }

    #[tokio::test]
    async fn repair_errors_when_no_code_block() {
        let target = sample_target();
        let llm = MockProvider::fixed("I cannot fix this.");
        let err = repair(
            &target,
            EngineKind::LibFuzzer,
            "bad source",
            "some error",
            &HarnessDraftContext::default(),
            hf_core::target::Sanitizer::Address,
            Box::new(llm),
        )
        .await;
        assert!(err.is_err());
    }

    /// A provider that records the last prompt it received, so tests can
    /// assert what context actually reached the model.
    struct CaptureProvider {
        seen: Arc<Mutex<String>>,
    }

    #[async_trait::async_trait]
    impl LlmProvider for CaptureProvider {
        async fn chat_completion(
            &self,
            request: &ChatRequest,
        ) -> Result<ChatResponse, ProviderError> {
            *self.seen.lock().expect("capture lock") = request
                .messages
                .last()
                .map(|m| m.content.clone())
                .unwrap_or_default();
            Ok(ChatResponse {
                id: "capture".to_owned(),
                model: "capture".to_owned(),
                content: Some(
                    "```c\nint LLVMFuzzerTestOneInput(const uint8_t *d, size_t n){return 0;}\n```"
                        .to_owned(),
                ),
                reasoning_content: None,
                tool_calls: Vec::new(),
                usage: TokenUsage::default(),
                finish_reason: FinishReason::Stop,
                raw_request: None,
                raw_response: None,
                provider_id: None,
                generated_images: Vec::new(),
            })
        }
        async fn chat_completion_stream(
            &self,
            _request: &ChatRequest,
        ) -> Result<ChatStreamResponse, ProviderError> {
            Err(ProviderError::Other {
                message: "no stream".to_owned(),
            })
        }
        fn metadata(&self) -> &ProviderMetadata {
            use hf_core::provider::{ProviderCapability, ProviderType, ToolCallingMode};
            static M: std::sync::OnceLock<ProviderMetadata> = std::sync::OnceLock::new();
            M.get_or_init(|| ProviderMetadata {
                id: hf_core::types::ProviderId::from_string("capture"),
                provider_type: ProviderType::Custom,
                model: "capture".to_owned(),
                tags: Vec::new(),
                capabilities: vec![ProviderCapability::Text],
                max_concurrency: 1,
                context_window: 128_000,
                cost_per_1k_input: 0.0,
                cost_per_1k_output: 0.0,
                tool_calling_mode: ToolCallingMode::Native,
            })
        }
    }

    #[tokio::test]
    async fn draft_analyzed_injects_related_context_into_prompt() {
        let target = sample_target();
        let seen = Arc::new(Mutex::new(String::new()));
        let related = vec![hf_prompt::RelatedContext {
            file: "src/caller.c".to_owned(),
            snippet: "void handle(void) { parse_header(buf, len); }".to_owned(),
        }];
        let draft = draft_analyzed(
            &target,
            EngineKind::LibFuzzer,
            &HarnessDraftContext {
                related: &related,
                build: None,
                examples: &[],
                analysis: None,
                target_source: None,
            },
            hf_core::target::Sanitizer::Address,
            false,
            Box::new(CaptureProvider {
                seen: Arc::clone(&seen),
            }),
        )
        .await
        .expect("draft should succeed");
        assert!(draft.source.contains("LLVMFuzzerTestOneInput"));
        let prompt = seen.lock().expect("capture lock").clone();
        assert!(prompt.contains("Related project context"), "{prompt}");
        assert!(prompt.contains("parse_header(buf, len);"), "{prompt}");
    }

    #[tokio::test]
    async fn draft_analyzed_injects_build_context_into_prompt() {
        let target = sample_target();
        let seen = Arc::new(Mutex::new(String::new()));
        let build = hf_core::build::BuildContext {
            include_dirs: vec![std::path::PathBuf::from("/proj/include")],
            defines: vec!["-DHAVE_CONFIG_H=1".to_owned()],
            ..hf_core::build::BuildContext::default()
        };
        draft_analyzed(
            &target,
            EngineKind::LibFuzzer,
            &HarnessDraftContext {
                related: &[],
                build: Some(&build),
                examples: &[],
                analysis: None,
                target_source: None,
            },
            hf_core::target::Sanitizer::Address,
            false,
            Box::new(CaptureProvider {
                seen: Arc::clone(&seen),
            }),
        )
        .await
        .expect("draft should succeed");

        let prompt = seen.lock().expect("capture lock").clone();
        assert!(prompt.contains("Project build context"), "{prompt}");
        assert!(prompt.contains("HAVE_CONFIG_H=1"), "{prompt}");
    }

    #[tokio::test]
    async fn draft_analyzed_without_context_sends_base_prompt() {
        let target = sample_target();
        let seen = Arc::new(Mutex::new(String::new()));
        draft_analyzed(
            &target,
            EngineKind::LibFuzzer,
            &HarnessDraftContext {
                related: &[],
                build: None,
                examples: &[],
                analysis: None,
                target_source: None,
            },
            hf_core::target::Sanitizer::Address,
            false,
            Box::new(CaptureProvider {
                seen: Arc::clone(&seen),
            }),
        )
        .await
        .expect("draft should succeed");
        let prompt = seen.lock().expect("capture lock").clone();
        assert!(!prompt.contains("Related project context"), "{prompt}");
        assert_eq!(
            prompt,
            hf_prompt::render_harness_prompt(&target, EngineKind::LibFuzzer)
        );
    }

    #[tokio::test]
    async fn draft_analyzed_conditions_the_prompt_on_accepted_harnesses() {
        let target = sample_target();
        let seen = Arc::new(Mutex::new(String::new()));
        let examples = vec![hf_prompt::AcceptedExample {
            target_symbol: "parse_frame".to_owned(),
            source: "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n){return 0;}".to_owned(),
        }];
        draft_analyzed(
            &target,
            EngineKind::LibFuzzer,
            &HarnessDraftContext {
                related: &[],
                build: None,
                examples: &examples,
                analysis: None,
                target_source: None,
            },
            hf_core::target::Sanitizer::Address,
            false,
            Box::new(CaptureProvider {
                seen: Arc::clone(&seen),
            }),
        )
        .await
        .expect("draft should succeed");
        let prompt = seen.lock().expect("capture lock").clone();
        assert!(
            prompt.contains("Previously accepted"),
            "the examples section must reach the model: {prompt}"
        );
        assert!(prompt.contains("parse_frame"), "{prompt}");
    }

    #[tokio::test]
    async fn draft_analyzed_carries_the_retained_target_definition() {
        let target = sample_target();
        let seen = Arc::new(Mutex::new(String::new()));
        let section = hf_prompt::render_target_source_section(
            "src/parse.c",
            7,
            "int parse(void) { return 1; }",
        );
        draft_analyzed(
            &target,
            EngineKind::LibFuzzer,
            &HarnessDraftContext {
                related: &[],
                build: None,
                examples: &[],
                analysis: None,
                target_source: Some(&section),
            },
            hf_core::target::Sanitizer::Address,
            false,
            Box::new(CaptureProvider {
                seen: Arc::clone(&seen),
            }),
        )
        .await
        .expect("draft should succeed");
        let prompt = seen.lock().expect("capture lock").clone();
        assert!(
            prompt.ends_with(&section),
            "the retained section must reach the model verbatim: {prompt}"
        );
    }

    #[tokio::test]
    async fn draft_analyzed_with_no_sections_matches_the_context_prompt() {
        let target = sample_target();
        let seen = Arc::new(Mutex::new(String::new()));
        draft_analyzed(
            &target,
            EngineKind::LibFuzzer,
            &HarnessDraftContext {
                related: &[],
                build: None,
                examples: &[],
                analysis: None,
                target_source: None,
            },
            hf_core::target::Sanitizer::Address,
            false,
            Box::new(CaptureProvider {
                seen: Arc::clone(&seen),
            }),
        )
        .await
        .expect("draft should succeed");
        let prompt = seen.lock().expect("capture lock").clone();
        assert_eq!(
            prompt,
            hf_prompt::render_harness_prompt_with_examples(
                &target,
                EngineKind::LibFuzzer,
                &[],
                None,
                &[]
            )
        );
    }

    /// A provider answering with the canonical persistent-mode harness.
    struct PersistentCaptureProvider {
        seen: Arc<Mutex<String>>,
    }

    #[async_trait::async_trait]
    impl LlmProvider for PersistentCaptureProvider {
        async fn chat_completion(
            &self,
            request: &ChatRequest,
        ) -> Result<ChatResponse, ProviderError> {
            *self.seen.lock().expect("capture lock") = request
                .messages
                .last()
                .map(|m| m.content.clone())
                .unwrap_or_default();
            let source = crate::persistent::render_harness_source(
                &crate::persistent::PersistentHarnessParts {
                    symbol: "parse_header",
                    location: "src/parse.c:1",
                    signature: Some("int parse_header(const uint8_t*, size_t)"),
                    includes: "",
                    forward_decl: "int parse_header(const uint8_t *data, size_t len);",
                    body: "    parse_header((const uint8_t *)data, size);",
                },
            );
            Ok(ChatResponse {
                id: "capture".to_owned(),
                model: "capture".to_owned(),
                content: Some(format!("```c\n{source}\n```")),
                reasoning_content: None,
                tool_calls: Vec::new(),
                usage: TokenUsage::default(),
                finish_reason: FinishReason::Stop,
                raw_request: None,
                raw_response: None,
                provider_id: None,
                generated_images: Vec::new(),
            })
        }
        async fn chat_completion_stream(
            &self,
            _request: &ChatRequest,
        ) -> Result<ChatStreamResponse, ProviderError> {
            Err(ProviderError::Other {
                message: "no stream".to_owned(),
            })
        }
        fn metadata(&self) -> &ProviderMetadata {
            use hf_core::provider::{ProviderCapability, ProviderType, ToolCallingMode};
            static M: std::sync::OnceLock<ProviderMetadata> = std::sync::OnceLock::new();
            M.get_or_init(|| ProviderMetadata {
                id: hf_core::types::ProviderId::from_string("capture"),
                provider_type: ProviderType::Custom,
                model: "capture".to_owned(),
                tags: Vec::new(),
                capabilities: vec![ProviderCapability::Text],
                max_concurrency: 1,
                context_window: 128_000,
                cost_per_1k_input: 0.0,
                cost_per_1k_output: 0.0,
                tool_calling_mode: ToolCallingMode::Native,
            })
        }
    }

    #[tokio::test]
    async fn persistent_draft_uses_the_persistent_prompt_and_records_the_driverless_build() {
        let target = sample_target();
        let seen = Arc::new(Mutex::new(String::new()));
        let draft = draft_analyzed(
            &target,
            EngineKind::AflPlusPlus,
            &HarnessDraftContext {
                related: &[],
                build: None,
                examples: &[],
                analysis: None,
                target_source: None,
            },
            hf_core::target::Sanitizer::Address,
            true,
            Box::new(PersistentCaptureProvider {
                seen: Arc::clone(&seen),
            }),
        )
        .await
        .expect("draft should succeed");
        let prompt = seen.lock().expect("capture lock").clone();
        assert!(prompt.contains("persistent mode"), "{prompt}");
        assert!(prompt.contains("__AFL_LOOP"), "{prompt}");
        assert!(prompt.contains("__AFL_FUZZ_INIT"), "{prompt}");
        // The recorded build command must match the drafted source's shape:
        // the persistent harness owns main and links no libFuzzer driver.
        assert!(crate::persistent::is_persistent_source(&draft.source));
        assert!(
            !draft
                .build_cmd
                .args
                .iter()
                .any(|arg| arg == "-fsanitize=fuzzer"),
            "{:?}",
            draft.build_cmd.args
        );
    }

    #[tokio::test]
    async fn persistent_draft_rejects_a_non_afl_engine_before_calling_the_model() {
        let target = sample_target();
        let seen = Arc::new(Mutex::new(String::new()));
        let error = draft_analyzed(
            &target,
            EngineKind::LibFuzzer,
            &HarnessDraftContext {
                related: &[],
                build: None,
                examples: &[],
                analysis: None,
                target_source: None,
            },
            hf_core::target::Sanitizer::Address,
            true,
            Box::new(PersistentCaptureProvider {
                seen: Arc::clone(&seen),
            }),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("afl++"), "{error}");
        assert!(
            seen.lock().expect("capture lock").is_empty(),
            "no model call may be spent on an unbuildable flavor"
        );
    }

    #[tokio::test]
    async fn repair_of_a_persistent_source_keeps_the_persistent_guidance() {
        let target = sample_target();
        let failing = "int main(void) { while (__AFL_LOOP(100)) { } return 0; }";
        let seen = Arc::new(Mutex::new(String::new()));
        let draft = repair(
            &target,
            EngineKind::AflPlusPlus,
            failing,
            "error: expected expression",
            &HarnessDraftContext::default(),
            hf_core::target::Sanitizer::Address,
            Box::new(PersistentCaptureProvider {
                seen: Arc::clone(&seen),
            }),
        )
        .await
        .expect("repair should succeed");
        let prompt = seen.lock().expect("capture lock").clone();
        assert!(
            prompt.contains("persistent-mode structure"),
            "a persistent failing source must be repaired toward the persistent contract: {prompt}"
        );
        // The repaired source is persistent, so the recorded build drops the driver.
        assert!(
            !draft
                .build_cmd
                .args
                .iter()
                .any(|arg| arg == "-fsanitize=fuzzer"),
            "{:?}",
            draft.build_cmd.args
        );
    }

    #[tokio::test]
    async fn refine_of_a_persistent_source_keeps_the_persistent_guidance() {
        let target = sample_target();
        let current = "int main(void) { while (__AFL_LOOP(100)) { } return 0; }";
        let seen = Arc::new(Mutex::new(String::new()));
        let draft = refine(
            &target,
            EngineKind::AflPlusPlus,
            current,
            &["decode_frame".to_owned()],
            &HarnessDraftContext::default(),
            hf_core::target::Sanitizer::Address,
            Box::new(PersistentCaptureProvider {
                seen: Arc::clone(&seen),
            }),
        )
        .await
        .expect("refine should succeed");
        let prompt = seen.lock().expect("capture lock").clone();
        assert!(prompt.contains("__AFL_LOOP"), "{prompt}");
        assert!(
            !draft
                .build_cmd
                .args
                .iter()
                .any(|arg| arg == "-fsanitize=fuzzer"),
            "{:?}",
            draft.build_cmd.args
        );
    }

    /// A runtime whose compile command returns a fixed exit code + output, so
    /// the compile-failure path is exercised without Docker.
    struct ScriptedRuntime {
        exit_code: i32,
        stderr: String,
    }

    #[async_trait::async_trait]
    impl RuntimeAdapter for ScriptedRuntime {
        async fn run_command(
            &self,
            _cmd: &[String],
            cwd: &Path,
            _limits: &hf_core::runtime::ResourceLimits,
        ) -> Result<hf_core::runtime::CommandResult, ClassifiedError> {
            Ok(hf_core::runtime::CommandResult {
                exit_code: self.exit_code,
                stdout: String::new(),
                stderr: self.stderr.clone(),
                workspace: cwd.to_path_buf(),
                termination: hf_core::runtime::CommandTermination::Completed,
            })
        }
        async fn write_file(&self, _path: &Path, _content: &str) -> Result<(), ClassifiedError> {
            Ok(())
        }
        async fn read_file(&self, _path: &Path) -> Result<String, ClassifiedError> {
            Ok(String::new())
        }
    }

    fn sample_harness() -> Harness {
        Harness {
            id: uuid::Uuid::nil(),
            target_id: uuid::Uuid::nil(),
            engine: EngineKind::LibFuzzer,
            source: "int LLVMFuzzerTestOneInput(const uint8_t*d,size_t n){return 0;}".to_owned(),
            language: TargetLanguage::C,
            build_cmd: build_command(
                EngineKind::LibFuzzer,
                TargetLanguage::C,
                "fuzz_t",
                hf_core::target::Sanitizer::Address,
            )
            .unwrap(),
            sanitizer: hf_core::target::Sanitizer::Address,
            status: HarnessStatus::Draft,
            smoke_run: None,
            custom_mutator: None,
            cmplog: None,
        }
    }

    #[tokio::test]
    async fn try_compile_reports_structured_failure_on_nonzero_exit() {
        let dir = tempfile::tempdir().unwrap();
        let rt = ScriptedRuntime {
            exit_code: 1,
            stderr: "harness.c:1:5: error: implicit declaration of 'frob'".to_owned(),
        };
        let result = try_compile(sample_harness(), &rt, dir.path())
            .await
            .expect("infra ok");
        match result {
            CompileResult::Failed(f) => {
                assert_eq!(f.exit_code, 1);
                assert!(f.diagnostics().contains("implicit declaration of 'frob'"));
            }
            CompileResult::Ok(_) => panic!("expected a compile failure"),
        }
    }

    #[tokio::test]
    async fn try_compile_returns_compiled_harness_on_success() {
        let dir = tempfile::tempdir().unwrap();
        let rt = ScriptedRuntime {
            exit_code: 0,
            stderr: String::new(),
        };
        let result = try_compile(sample_harness(), &rt, dir.path())
            .await
            .expect("infra ok");
        match result {
            CompileResult::Ok(h) => assert_eq!(h.status, HarnessStatus::Compiled),
            CompileResult::Failed(_) => panic!("expected success"),
        }
    }

    #[test]
    fn a_coverage_build_compiles_what_the_fuzzing_build_compiled() {
        let workspace = tempfile::tempdir().unwrap();
        std::fs::write(workspace.path().join("harness.c"), "int x;").unwrap();
        std::fs::write(workspace.path().join("ares_create_query.c"), "int q;").unwrap();
        std::fs::write(workspace.path().join("adig.c"), "int main(void){return 0;}").unwrap();
        let mut harness = sample_harness();
        harness.build_cmd.extra_flags = vec!["-I/work".to_owned(), "-DHAVE_CONFIG_H".to_owned()];

        let script = coverage_build_script(&harness, workspace.path(), "fuzz_cov")
            .expect("a C harness has a coverage build");

        assert!(
            script.contains("-fprofile-instr-generate -fcoverage-mapping"),
            "{script}"
        );
        assert!(
            script.contains("'-DHAVE_CONFIG_H'"),
            "project defines kept: {script}"
        );
        assert!(
            script.contains("ares_create_query.c"),
            "project units linked: {script}"
        );
        assert!(
            script.contains("-Dmain=oxfuzz_project_main"),
            "a project main is renamed: {script}"
        );
        assert!(
            !script.contains("-fsanitize=address"),
            "no sanitizer: {script}"
        );
        assert!(script.contains("/work/'fuzz_cov'"), "{script}");
        assert!(
            !script.contains("*.c"),
            "no glob over the workspace: {script}"
        );
    }

    #[test]
    fn a_coverage_build_links_the_profile_flush_object_built_without_project_flags() {
        let workspace = tempfile::tempdir().unwrap();
        std::fs::write(workspace.path().join("harness.c"), "int x;").unwrap();
        let mut harness = sample_harness();
        harness.build_cmd.extra_flags = vec!["-DHAVE_CONFIG_H".to_owned(), "-Werror".to_owned()];

        let script = coverage_build_script(&harness, workspace.path(), "fuzz_cov").unwrap();

        let (flush, build) = script
            .split_once(" -o /tmp/oxfuzz_cov_flush.o && ")
            .expect("the flush object is compiled first");
        assert!(flush.contains("__llvm_profile_write_file"), "{flush}");
        assert!(
            !flush.contains("-Werror") && !flush.contains("HAVE_CONFIG_H"),
            "no project flag reaches the flush source: {flush}"
        );
        assert!(
            build.contains(" /tmp/oxfuzz_cov_flush.o -o /tmp/'fuzz_cov'"),
            "the object is on the link line: {build}"
        );
    }

    #[test]
    fn a_standalone_coverage_build_uses_the_same_flags_and_flush_object() {
        let script = standalone_coverage_build_script("fuzz_cov");
        assert!(
            script.ends_with(
                "clang -g -O1 -fsanitize=fuzzer -fprofile-instr-generate -fcoverage-mapping *.c \
                 /tmp/oxfuzz_cov_flush.o -o 'fuzz_cov'"
            ),
            "{script}"
        );
    }

    /// Replays of a stand-in coverage binary: it starts its profile empty, as
    /// the LLVM runtime does, and writes the names of the inputs it ran when
    /// it exits or when the flush handler would run (`crash`). An input
    /// holding `die` ends it with nothing written, as a kill does.
    #[cfg(unix)]
    mod coverage_replay {
        use std::os::unix::fs::PermissionsExt;
        use std::path::Path;

        use super::super::{coverage_replay_script, coverage_replay_script_within};

        const STAND_IN: &str = r#"#!/bin/sh
out=$(printf '%s' "$LLVM_PROFILE_FILE" | sed "s/%p/$$/")
: > "$out"
seen=""
for a in "$@"; do
  case "$a" in -*) continue ;; esac
  seen="$seen$(basename "$a")
"
  case "$(cat "$a")" in
    crash) printf '%s' "$seen" > "$out"; exit 77 ;;
    die) exit 9 ;;
  esac
done
printf '%s' "$seen" > "$out"
"#;

        fn executable(path: &Path, body: &str) {
            std::fs::write(path, body).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        /// Replay `inputs` (name, content) and return the lines of every
        /// profile, sorted and deduplicated, with the number of profiles.
        fn replay(inputs: &[(&str, &str)]) -> (Vec<String>, usize) {
            replay_with(inputs, None)
        }

        /// [`replay`] with at most `max_profiles` profiles, or the limit the
        /// service uses.
        fn replay_with(
            inputs: &[(&str, &str)],
            max_profiles: Option<usize>,
        ) -> (Vec<String>, usize) {
            let dir = tempfile::tempdir().unwrap();
            let tools = dir.path().join("tools");
            std::fs::create_dir_all(&tools).unwrap();
            // macOS has no `timeout`; the sandbox image does.
            executable(&tools.join("timeout"), "#!/bin/sh\nshift\nexec \"$@\"\n");
            executable(&dir.path().join("fuzz_cov"), STAND_IN);
            std::fs::create_dir_all(dir.path().join("corpus")).unwrap();
            std::fs::create_dir_all(dir.path().join("prof")).unwrap();
            for (name, content) in inputs {
                std::fs::write(dir.path().join("corpus").join(name), content).unwrap();
            }
            let path = format!(
                "{}:{}",
                tools.display(),
                std::env::var("PATH").unwrap_or_default()
            );
            let status = std::process::Command::new("sh")
                .arg("-c")
                .arg(match max_profiles {
                    Some(max) => coverage_replay_script_within("./fuzz_cov", "corpus", "prof", max),
                    None => coverage_replay_script("./fuzz_cov", "corpus", "prof"),
                })
                .current_dir(dir.path())
                .env("PATH", path)
                .status()
                .unwrap();
            assert!(status.success(), "the replay itself never fails");
            let mut lines = Vec::new();
            let mut profiles = 0;
            for entry in std::fs::read_dir(dir.path().join("prof")).unwrap() {
                let path = entry.unwrap().path();
                assert_eq!(path.extension().and_then(|e| e.to_str()), Some("profraw"));
                profiles += 1;
                lines.extend(
                    std::fs::read_to_string(path)
                        .unwrap()
                        .lines()
                        .map(str::to_owned),
                );
            }
            lines.sort();
            lines.dedup();
            (lines, profiles)
        }

        #[test]
        fn inputs_around_a_crashing_one_are_still_counted_and_so_is_the_crash() {
            let (ran, _) = replay(&[
                ("a_ok", "x"),
                ("b_crash", "crash"),
                ("c_ok", "y"),
                ("d name with space", "z"),
            ]);
            assert_eq!(ran, ["a_ok", "b_crash", "c_ok", "d name with space"]);
        }

        #[test]
        fn an_input_that_kills_the_process_costs_only_itself() {
            let (ran, _) = replay(&[("a_ok", "x"), ("b_die", "die"), ("c_ok", "y")]);
            assert_eq!(ran, ["a_ok", "c_ok"]);
        }

        #[test]
        fn a_clean_corpus_is_one_process() {
            let (ran, profiles) = replay(&[("a", "x"), ("b", "y"), ("c", "z")]);
            assert_eq!(ran, ["a", "b", "c"]);
            assert_eq!(profiles, 1);
        }

        /// Every process leaves a profile, and a corpus of crashing inputs
        /// runs one process per input: the replay stops starting groups once
        /// the profiles reach the limit, so they cannot fill the disk.
        #[test]
        fn the_replay_stops_once_the_profiles_reach_the_limit() {
            let names: Vec<String> = (0..130).map(|n| format!("in{n:03}")).collect();
            let inputs: Vec<(&str, &str)> =
                names.iter().map(|name| (name.as_str(), "crash")).collect();
            let (ran, profiles) = replay_with(&inputs, Some(3));
            // The first group of 64 crashed and ran again file by file; no
            // other group started.
            assert_eq!(profiles, 65);
            assert_eq!(ran.len(), 64);
            let (ran, profiles) = replay_with(&inputs, None);
            assert_eq!(ran.len(), 130);
            assert_eq!(profiles, 133);
        }

        #[test]
        fn an_empty_corpus_still_runs_the_start_up_once() {
            let (ran, profiles) = replay(&[]);
            assert!(ran.is_empty());
            assert_eq!(profiles, 1);
        }
    }

    #[test]
    fn a_coverage_build_is_refused_where_no_llvm_source_coverage_applies() {
        let workspace = tempfile::tempdir().unwrap();
        let mut harness = sample_harness();
        harness.language = TargetLanguage::Rust;
        assert!(coverage_build_script(&harness, workspace.path(), "fuzz_cov").is_none());
        let persistent = persistent_harness(EngineKind::AflPlusPlus, false);
        assert!(coverage_build_script(&persistent, workspace.path(), "fuzz_cov").is_none());
    }

    /// A project's own harness that calls `HF_ITER` owns `main` and gets its
    /// input from honggfuzz. The coverage build is clang with the libFuzzer
    /// driver, which defines `main` too and no `HF_ITER`: the link fails. Such
    /// a harness has no coverage build, like one that owns its AFL++ loop.
    #[test]
    fn a_harness_that_owns_its_honggfuzz_loop_has_no_coverage_build() {
        let workspace = tempfile::tempdir().unwrap();
        let mut harness = sample_harness();
        harness.engine = EngineKind::Honggfuzz;
        harness.source = "#include <stddef.h>\n#include <stdint.h>\n\
            extern void HF_ITER(const uint8_t **buf, size_t *len);\n\
            int main(void) { for (;;) { const uint8_t *b; size_t n; HF_ITER(&b, &n); } }\n"
            .to_owned();
        assert!(coverage_build_script(&harness, workspace.path(), "fuzz_cov").is_none());
        // A harness the libFuzzer driver runs keeps its coverage build under
        // honggfuzz, also when a comment names the macro.
        harness.source = "// HF_ITER is the other way to write this.\n\
            int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) { return 0; }\n"
            .to_owned();
        assert!(coverage_build_script(&harness, workspace.path(), "fuzz_cov").is_some());
    }

    /// A harness in the AFL++ persistent-mode shape: owns `main`, the
    /// forkserver loop, and the shared-memory testcase buffer.
    fn persistent_harness(engine: EngineKind, with_driver: bool) -> Harness {
        let source =
            crate::persistent::render_harness_source(&crate::persistent::PersistentHarnessParts {
                symbol: "parse_entry",
                location: "src/parse.c:42",
                signature: Some("int parse_entry(const uint8_t *data, size_t len)"),
                includes: "",
                forward_decl: "int parse_entry(const uint8_t *data, size_t len);",
                body: "    parse_entry((const uint8_t *)data, size);",
            });
        let mut build_cmd = build_command(
            engine,
            TargetLanguage::C,
            "fuzz_parse_entry",
            hf_core::target::Sanitizer::Address,
        )
        .unwrap();
        if !with_driver {
            build_cmd.args.retain(|arg| arg != "-fsanitize=fuzzer");
        }
        Harness {
            id: uuid::Uuid::nil(),
            target_id: uuid::Uuid::nil(),
            engine,
            source,
            language: TargetLanguage::C,
            build_cmd,
            sanitizer: hf_core::target::Sanitizer::Address,
            status: HarnessStatus::Draft,
            smoke_run: None,
            custom_mutator: None,
            cmplog: None,
        }
    }

    #[tokio::test]
    async fn try_compile_rejects_a_persistent_source_with_a_driver_build() {
        // The pairing cannot link (`__afl_sharedmem_fuzzing` defined strongly
        // twice); fail with the fix named instead of feeding the linker error
        // to a repair loop.
        let dir = tempfile::tempdir().unwrap();
        let rt = ScriptedRuntime {
            exit_code: 0,
            stderr: String::new(),
        };
        let error = try_compile(
            persistent_harness(EngineKind::AflPlusPlus, true),
            &rt,
            dir.path(),
        )
        .await
        .unwrap_err();
        let message = error.to_string();
        assert!(message.contains("-fsanitize=fuzzer"), "{message}");
        assert!(message.contains("build_command_for_source"), "{message}");
    }

    #[tokio::test]
    async fn try_compile_rejects_a_persistent_source_for_a_non_afl_engine() {
        let dir = tempfile::tempdir().unwrap();
        let rt = ScriptedRuntime {
            exit_code: 0,
            stderr: String::new(),
        };
        let error = try_compile(
            persistent_harness(EngineKind::LibFuzzer, true),
            &rt,
            dir.path(),
        )
        .await
        .unwrap_err();
        let message = error.to_string();
        assert!(message.contains("afl++"), "{message}");
    }

    #[tokio::test]
    async fn try_compile_builds_a_persistent_afl_harness_without_the_driver() {
        let dir = tempfile::tempdir().unwrap();
        let rt = ScriptedRuntime {
            exit_code: 0,
            stderr: String::new(),
        };
        let result = try_compile(
            persistent_harness(EngineKind::AflPlusPlus, false),
            &rt,
            dir.path(),
        )
        .await
        .expect("infra ok");
        match result {
            CompileResult::Ok(h) => assert_eq!(h.status, HarnessStatus::Compiled),
            CompileResult::Failed(f) => panic!("expected success, got {f:?}"),
        }
    }

    #[tokio::test]
    async fn refine_extracts_improved_source() {
        let target = sample_target();
        let llm = MockProvider::fixed(
            "```c\nint LLVMFuzzerTestOneInput(const uint8_t *d, size_t n){ if(n>0) decode_frame(d,n); return 0; }\n```",
        );
        let draft = refine(
            &target,
            EngineKind::LibFuzzer,
            "int LLVMFuzzerTestOneInput(const uint8_t*d,size_t n){return 0;}",
            &["decode_frame".to_owned()],
            &HarnessDraftContext::default(),
            hf_core::target::Sanitizer::Address,
            Box::new(llm),
        )
        .await
        .expect("refine should succeed");
        assert!(draft.source.contains("decode_frame"));
        assert_eq!(draft.rationale, "refine");
    }

    #[test]
    fn parse_seed_array_decodes_a_hex_array_from_prose() {
        // A reply padded with prose still yields the hex entries:
        // "89504e47" = PNG magic; "7b7d" = "{}".
        let seeds = parse_seed_array("Sure: [\"89504e47\", \"7b7d\"]", 8);
        assert_eq!(seeds.len(), 2);
        assert_eq!(seeds[0], vec![0x89, 0x50, 0x4e, 0x47]);
        assert_eq!(seeds[1], b"{}".to_vec());
    }

    #[test]
    fn parse_seed_array_falls_back_to_utf8_and_caps() {
        // "PNG" is not even-length hex -> treated as UTF-8 bytes.
        let seeds = parse_seed_array("[\"PNG\", \"7b7d\", \"00\"]", 2);
        assert_eq!(seeds.len(), 2, "capped at max");
        assert_eq!(seeds[0], b"PNG".to_vec());
        assert_eq!(seeds[1], b"{}".to_vec());
    }

    #[test]
    fn parse_seed_array_empty_on_no_array() {
        assert!(parse_seed_array("no json here", 8).is_empty());
    }

    #[test]
    fn truncate_diagnostics_caps_length_on_char_boundary() {
        let big = "e".repeat(MAX_REPAIR_DIAGNOSTICS_CHARS + 500);
        assert_eq!(
            truncate_diagnostics(&big).len(),
            MAX_REPAIR_DIAGNOSTICS_CHARS
        );
        let small = "short";
        assert_eq!(truncate_diagnostics(small), "short");
    }

    #[test]
    fn summarize_diagnostics_keeps_distinct_error_lines_and_names_the_elided_rest() {
        let mut lines = vec!["clang version 17.0.0".to_owned()];
        lines.extend((0..30).map(|i| {
            format!("src/harness.c:{i}:5: error: use of undeclared identifier 'sym_{i}'")
        }));
        let diagnostics = lines.join("\n");
        let summary = summarize_diagnostics(&diagnostics);
        assert!(
            summary.contains("src/harness.c:0:5: error: use of undeclared identifier 'sym_0'"),
            "{summary}"
        );
        assert!(
            summary.contains("src/harness.c:19:5: error: use of undeclared identifier 'sym_19'"),
            "{summary}"
        );
        assert!(
            !summary.contains("sym_20"),
            "the 21st distinct error must be elided: {summary}"
        );
        assert!(summary.contains("10 more"), "{summary}");
    }

    #[test]
    fn summarize_diagnostics_dedupes_repeated_macro_expansion_errors() {
        // clang repeats the same error once per macro-expansion backtrace frame.
        let line = "src/harness.c:7:9: error: expected expression";
        let diagnostics = format!("{line}\n{line}\n{line}\n");
        let summary = summarize_diagnostics(&diagnostics);
        assert_eq!(summary.matches(line).count(), 1, "{summary}");
        assert!(!summary.contains("more"), "{summary}");
    }

    #[test]
    fn summarize_diagnostics_keeps_rustc_headers_and_locations_and_drops_build_noise() {
        let diagnostics = "   Compiling fuzz v0.1.0 (/work/fuzz)\n\
                           error[E0308]: mismatched types\n\
                            --> fuzz_targets/fuzz_x.rs:5:21\n\
                           warning: unused variable: `data`\n";
        let summary = summarize_diagnostics(diagnostics);
        assert!(
            summary.contains("error[E0308]: mismatched types"),
            "{summary}"
        );
        assert!(
            summary.contains("--> fuzz_targets/fuzz_x.rs:5:21"),
            "{summary}"
        );
        assert!(
            summary.contains("warning: unused variable: `data`"),
            "{summary}"
        );
        assert!(
            !summary.contains("Compiling"),
            "build noise must be dropped: {summary}"
        );
    }

    #[test]
    fn summarize_diagnostics_falls_back_to_head_truncation_without_diagnostic_lines() {
        // An unknown tool's output still reaches the repair prompt, unfiltered.
        let noise = "word ".repeat(2_000);
        assert_eq!(summarize_diagnostics(&noise), truncate_diagnostics(&noise));
    }

    #[test]
    fn summarize_diagnostics_respects_the_character_budget() {
        let diagnostics = (0..40)
            .map(|i| format!("src/file{i}.c:{i}:1: error: {}", "x".repeat(300)))
            .collect::<Vec<_>>()
            .join("\n");
        let summary = summarize_diagnostics(&diagnostics);
        assert!(
            summary.len() <= MAX_REPAIR_DIAGNOSTICS_CHARS,
            "summary exceeded the budget: {}",
            summary.len()
        );
    }

    #[test]
    fn afl_smoke_rate_comes_from_the_engines_own_stats_file() {
        let out = tempfile::tempdir().unwrap();
        let instance = out.path().join("default");
        std::fs::create_dir(&instance).unwrap();
        std::fs::write(
            instance.join("fuzzer_stats"),
            "run_time          : 60\nexecs_done        : 16117097\nexecs_per_sec     : 268613.81\n",
        )
        .unwrap();
        // AFL++ without its UI prints per-test-case lines whose numbers are not
        // rates; the scrape of this real line used to become the smoke rate.
        let log = "[*] Fuzzing test case #53 (64 total, 0 crashes saved, perf_score=459, exec_us=3, hits=0, map=9)";
        let rate = smoke_execs_per_sec(EngineKind::AflPlusPlus, out.path(), log);
        assert!((rate - 268_613.81).abs() < 0.01, "{rate}");
    }

    #[test]
    fn smoke_rate_falls_back_to_the_log_without_measured_afl_stats() {
        let out = tempfile::tempdir().unwrap();
        // No stats file at all.
        let log = "    exec speed : 1234.5/sec";
        let rate = smoke_execs_per_sec(EngineKind::AflPlusPlus, out.path(), log);
        assert!((rate - 1234.5).abs() < f64::EPSILON, "{rate}");
        // A startup snapshot (run_time 0) is not a measurement.
        let instance = out.path().join("default");
        std::fs::create_dir(&instance).unwrap();
        std::fs::write(
            instance.join("fuzzer_stats"),
            "run_time          : 0\nexecs_per_sec     : 8000.00\n",
        )
        .unwrap();
        let rate = smoke_execs_per_sec(EngineKind::AflPlusPlus, out.path(), log);
        assert!((rate - 1234.5).abs() < f64::EPSILON, "{rate}");
        // Other engines never consult an AFL++ stats file.
        let rate = smoke_execs_per_sec(EngineKind::LibFuzzer, out.path(), "exec/s: 500");
        assert!((rate - 500.0).abs() < f64::EPSILON, "{rate}");
    }

    #[test]
    fn parses_libfuzzer_exec_per_sec_peak() {
        // libFuzzer writes "exec/s:" to stderr, starting at 0, then ramping up.
        let log = "\
#2 INITED cov: 12 ft: 13 corp: 1/1b exec/s: 0 rss: 30Mb
#1024 pulse cov: 40 ft: 50 corp: 5/9b exec/s: 51200 rss: 35Mb
#4096 pulse cov: 60 ft: 70 corp: 9/40b exec/s: 48000 rss: 36Mb";
        // Reports the peak, not the first (0) sample.
        assert!((parse_execs_per_sec(log) - 51200.0).abs() < f64::EPSILON);
    }

    #[test]
    fn parses_generic_execs_phrasing() {
        assert!((parse_execs_per_sec("ran at 5000 execs/sec total") - 5000.0).abs() < f64::EPSILON);
        assert!((parse_execs_per_sec("execs_per_sec : 500") - 500.0).abs() < f64::EPSILON);
        assert!(parse_execs_per_sec("no throughput here").abs() < f64::EPSILON);
    }

    #[test]
    fn parses_honggfuzz_and_afl_speed_lines() {
        // honggfuzz reports throughput as "Speed: N/sec", AFL's UI as
        // "exec speed : N/sec" -- neither contains "exec/s"/"execs".
        assert!((parse_execs_per_sec("Speed: 5000/sec (avg: 4000)") - 5000.0).abs() < f64::EPSILON);
        assert!(
            (parse_execs_per_sec("    exec speed : 1234.5/sec") - 1234.5).abs() < f64::EPSILON,
            "AFL exec-speed line must be parsed as throughput"
        );
    }

    #[test]
    fn parses_go_native_status_lines_as_the_rate_not_elapsed_seconds() {
        // Real Go native fuzzer status lines: the throughput is the
        // parenthesized `(N/sec)` value. The generic "execs" branch would
        // read the elapsed wall-clock seconds (3) as the rate -- the smoke
        // summary would report the run duration as its throughput.
        let log = "\
fuzz: elapsed: 0s, gathering baseline coverage: 0/3 sources
fuzz: elapsed: 3s, execs: 12345 (4115/sec), new interesting: 5 (total: 8)
fuzz: elapsed: 60s, execs: 246900 (4115/sec), new interesting: 7 (total: 10)
";
        assert!(
            (parse_execs_per_sec(log) - 4115.0).abs() < f64::EPSILON,
            "the parenthesized rate must win over the elapsed seconds"
        );
    }

    #[test]
    fn smoke_sandbox_duration_adds_headroom() {
        // The sandbox wall-clock must exceed the fuzzer's own time budget so a
        // healthy non-crashing harness is not killed before its activity is
        // measured.
        assert_eq!(
            smoke_sandbox_duration(30),
            30 + hf_engine::runner::SANDBOX_TIMEOUT_HEADROOM_SECS
        );
        assert_eq!(smoke_sandbox_duration(u64::MAX), u64::MAX, "saturates");
    }

    #[test]
    fn a_managed_language_builds_only_under_the_engine_that_runs_it() {
        use hf_core::target::Sanitizer;
        // Go, Python, Java, and JavaScript each build under one engine. Every other
        // engine is refused by name rather than falling through to a C
        // compiler command, and a build without the language's feature says
        // so.
        for (language, own, compiled, expected) in [
            (
                TargetLanguage::Go,
                EngineKind::GoNative,
                cfg!(feature = "go-native-fuzzing"),
                "Go targets build only for the go-native engine",
            ),
            (
                TargetLanguage::Python,
                EngineKind::Atheris,
                cfg!(feature = "python-atheris"),
                "Python targets build only for the atheris engine",
            ),
            (
                TargetLanguage::Java,
                EngineKind::Jazzer,
                cfg!(feature = "jvm-jazzer"),
                "Java targets build only for the jazzer engine",
            ),
            (
                TargetLanguage::JavaScript,
                EngineKind::JazzerJs,
                cfg!(feature = "js-jazzer"),
                "JavaScript targets build only for the jazzer-js engine",
            ),
        ] {
            for engine in [
                EngineKind::LibFuzzer,
                EngineKind::AflPlusPlus,
                EngineKind::Honggfuzz,
                EngineKind::GoNative,
                EngineKind::Atheris,
                EngineKind::Jazzer,
                EngineKind::JazzerJs,
                EngineKind::Syzkaller,
            ] {
                if engine == own {
                    continue;
                }
                let message = build_command(engine, language, "fuzz_t", Sanitizer::Address)
                    .unwrap_err()
                    .to_string();
                if compiled {
                    assert!(message.contains(expected), "{message}");
                } else {
                    assert!(message.contains("this build does not include"), "{message}");
                }
            }
        }
        // The engine-mismatch guard is unchanged for a harnessable language.
        let error = build_command(
            EngineKind::GoNative,
            TargetLanguage::C,
            "fuzz_t",
            Sanitizer::Address,
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("the go-native engine builds only Go targets"),
            "{error}"
        );
    }

    #[cfg(feature = "go-native-fuzzing")]
    #[test]
    fn a_go_build_is_go_test_compile_only_and_takes_no_sanitizer() {
        use hf_core::target::Sanitizer;
        let source = "// oxfuzz:package-dir pkg/wire\npackage wire\nimport \"testing\"\nfunc FuzzParse(f *testing.F) {}\n";
        let build = build_command_for_source(
            EngineKind::GoNative,
            TargetLanguage::Go,
            "ignored",
            Sanitizer::Address,
            source,
        )
        .unwrap();
        assert_eq!(build.compiler, "go");
        assert!(
            build.args.contains(&"-c".to_owned()),
            "compiles, runs nothing"
        );
        assert!(build.args.contains(&"-fuzz=^FuzzParse$".to_owned()));
        assert_eq!(build.output, PathBuf::from("ignored"));
        // Before a draft exists, admission checks need only the tool.
        let bare = build_command(
            EngineKind::GoNative,
            TargetLanguage::Go,
            "fuzz_Parse",
            Sanitizer::Address,
        )
        .unwrap();
        assert_eq!(bare.args, ["test", "-c"]);
        for sanitizer in [Sanitizer::Undefined, Sanitizer::Memory, Sanitizer::Thread] {
            let error = build_command(EngineKind::GoNative, TargetLanguage::Go, "f", sanitizer)
                .unwrap_err();
            assert!(
                error.to_string().contains("does not apply to Go targets"),
                "{error}"
            );
        }
    }

    #[test]
    fn build_command_cpp_uses_cpp_compiler_driver() {
        use hf_core::target::Sanitizer;
        // C++ targets must link the C++ stdlib, which requires the ++ drivers.
        assert_eq!(
            build_command(
                EngineKind::LibFuzzer,
                TargetLanguage::Cpp,
                "fuzz_t",
                Sanitizer::Address
            )
            .unwrap()
            .compiler,
            "clang++"
        );
        assert_eq!(
            build_command(
                EngineKind::AflPlusPlus,
                TargetLanguage::Cpp,
                "fuzz_t",
                Sanitizer::Address
            )
            .unwrap()
            .compiler,
            "afl-clang-fast++"
        );
        // The pinned honggfuzz 2.6 install ships `hfuzz-clang++`; `hfuzz-c++`
        // does not exist in the sandbox image.
        assert_eq!(
            build_command(
                EngineKind::Honggfuzz,
                TargetLanguage::Cpp,
                "fuzz_t",
                Sanitizer::Address
            )
            .unwrap()
            .compiler,
            "hfuzz-clang++"
        );
        // C targets keep the C drivers.
        assert_eq!(
            build_command(
                EngineKind::LibFuzzer,
                TargetLanguage::C,
                "fuzz_t",
                Sanitizer::Address
            )
            .unwrap()
            .compiler,
            "clang"
        );
        assert_eq!(
            build_command(
                EngineKind::Honggfuzz,
                TargetLanguage::C,
                "fuzz_t",
                Sanitizer::Address
            )
            .unwrap()
            .compiler,
            "hfuzz-cc"
        );
    }

    #[test]
    fn build_command_address_keeps_the_asan_argv() {
        use hf_core::target::Sanitizer;
        let libfuzzer = build_command(
            EngineKind::LibFuzzer,
            TargetLanguage::C,
            "fuzz_t",
            Sanitizer::Address,
        )
        .unwrap();
        assert_eq!(libfuzzer.compiler, "clang");
        assert_eq!(
            libfuzzer.args,
            ["-fsanitize=fuzzer", "-fsanitize=address", "-g"]
        );
        let afl = build_command(
            EngineKind::AflPlusPlus,
            TargetLanguage::C,
            "fuzz_t",
            Sanitizer::Address,
        )
        .unwrap();
        assert_eq!(afl.compiler, "afl-clang-fast");
        assert_eq!(afl.args, ["-fsanitize=fuzzer", "-fsanitize=address", "-g"]);
        let honggfuzz = build_command(
            EngineKind::Honggfuzz,
            TargetLanguage::C,
            "fuzz_t",
            Sanitizer::Address,
        )
        .unwrap();
        assert_eq!(honggfuzz.compiler, "hfuzz-cc");
        assert_eq!(honggfuzz.args, ["-fsanitize=address", "-g"]);
    }

    #[test]
    fn build_command_undefined_maps_the_ubsan_argv_per_engine() {
        use hf_core::target::Sanitizer;
        // halt-on-error semantics (`-fno-sanitize-recover=undefined`): a UBSan
        // finding must terminate the process so the engine records a crash.
        let libfuzzer = build_command(
            EngineKind::LibFuzzer,
            TargetLanguage::C,
            "fuzz_t",
            Sanitizer::Undefined,
        )
        .unwrap();
        assert_eq!(libfuzzer.compiler, "clang");
        assert_eq!(
            libfuzzer.args,
            [
                "-fsanitize=fuzzer",
                "-fsanitize=undefined",
                "-fno-sanitize-recover=undefined",
                "-g"
            ]
        );
        // afl-clang-fast is a clang wrapper and passes the flags through
        // (verified against AFL++ 4.09c in the pinned sandbox image);
        // AFL_USE_UBSAN=1 is deliberately not used: it maps to
        // `-fsanitize-trap=...`, which kills the process without printing the
        // `runtime error:` diagnostics the triage pipeline classifies.
        let afl = build_command(
            EngineKind::AflPlusPlus,
            TargetLanguage::C,
            "fuzz_t",
            Sanitizer::Undefined,
        )
        .unwrap();
        assert_eq!(afl.compiler, "afl-clang-fast");
        assert_eq!(
            afl.args,
            [
                "-fsanitize=fuzzer",
                "-fsanitize=undefined",
                "-fno-sanitize-recover=undefined",
                "-g"
            ]
        );
        let honggfuzz = build_command(
            EngineKind::Honggfuzz,
            TargetLanguage::C,
            "fuzz_t",
            Sanitizer::Undefined,
        )
        .unwrap();
        assert_eq!(honggfuzz.compiler, "hfuzz-cc");
        assert_eq!(
            honggfuzz.args,
            [
                "-fsanitize=undefined",
                "-fno-sanitize-recover=undefined",
                "-g"
            ]
        );
    }

    #[test]
    fn build_command_undefined_uses_cpp_drivers_for_cpp() {
        use hf_core::target::Sanitizer;
        let libfuzzer = build_command(
            EngineKind::LibFuzzer,
            TargetLanguage::Cpp,
            "fuzz_t",
            Sanitizer::Undefined,
        )
        .unwrap();
        assert_eq!(libfuzzer.compiler, "clang++");
        let afl = build_command(
            EngineKind::AflPlusPlus,
            TargetLanguage::Cpp,
            "fuzz_t",
            Sanitizer::Undefined,
        )
        .unwrap();
        assert_eq!(afl.compiler, "afl-clang-fast++");
        // The pinned sandbox image ships `hfuzz-clang++`; no `hfuzz-c++`
        // binary exists.
        let honggfuzz = build_command(
            EngineKind::Honggfuzz,
            TargetLanguage::Cpp,
            "fuzz_t",
            Sanitizer::Undefined,
        )
        .unwrap();
        assert_eq!(honggfuzz.compiler, "hfuzz-clang++");
    }

    /// Admission and flags follow the 2026-11-21 probes of sandbox image 0.2.2:
    /// every userspace engine recorded a planted uninitialized read in a C
    /// target built with these flags.
    #[test]
    fn build_command_maps_memory_sanitizer_for_c_on_every_userspace_engine() {
        use hf_core::target::Sanitizer;
        for (engine, compiler, driver) in [
            (EngineKind::LibFuzzer, "clang", true),
            (EngineKind::AflPlusPlus, "afl-clang-fast", true),
            (EngineKind::Honggfuzz, "hfuzz-cc", false),
        ] {
            let command =
                build_command(engine, TargetLanguage::C, "fuzz_t", Sanitizer::Memory).unwrap();
            assert_eq!(command.compiler, compiler);
            let mut expected = vec!["-fsanitize=memory", "-fsanitize-memory-track-origins", "-g"];
            if driver {
                expected.insert(0, "-fsanitize=fuzzer");
            }
            assert_eq!(command.args, expected, "{engine:?}");
        }
    }

    /// C++ under `MSan` needs an instrumented standard library. Image 0.2.3
    /// carries an `MSan`-built libc++ and a libFuzzer built against it; with
    /// these flags a planted uninitialized read was reported and a clean
    /// control using `std::map`, `std::vector`, and string streams stayed
    /// clean, on libFuzzer and on honggfuzz (2026-11-21).
    #[test]
    fn build_command_maps_memory_sanitizer_for_cpp_onto_the_instrumented_libcxx() {
        use hf_core::target::Sanitizer;
        let libcxx = [
            "-fsanitize=memory",
            "-fsanitize-memory-track-origins",
            "-stdlib=libc++",
            "-nostdinc++",
            "-isystem",
            "/opt/oxfuzz/msan-libcxx/include/c++/v1",
            "-L/opt/oxfuzz/msan-libcxx/lib",
            "-Wl,-rpath,/opt/oxfuzz/msan-libcxx/lib",
        ];

        let libfuzzer = build_command(
            EngineKind::LibFuzzer,
            TargetLanguage::Cpp,
            "fuzz_t",
            Sanitizer::Memory,
        )
        .unwrap();
        assert_eq!(libfuzzer.compiler, "clang++");
        // The packaged libFuzzer links libstdc++, so the driver flag only
        // instruments and the image's own libFuzzer archive supplies `main`.
        let mut expected = vec!["-fsanitize=fuzzer-no-link"];
        expected.extend(libcxx);
        expected.extend(["/opt/oxfuzz/msan-libcxx/lib/libFuzzer-msan.a", "-g"]);
        assert_eq!(libfuzzer.args, expected);

        let honggfuzz = build_command(
            EngineKind::Honggfuzz,
            TargetLanguage::Cpp,
            "fuzz_t",
            Sanitizer::Memory,
        )
        .unwrap();
        assert_eq!(honggfuzz.compiler, "hfuzz-clang++");
        let mut expected = libcxx.to_vec();
        expected.push("-g");
        assert_eq!(honggfuzz.args, expected);
    }

    /// An AFL++ C++ `MSan` binary did not start its forkserver in image 0.2.3.
    #[test]
    fn build_command_rejects_memory_sanitizer_for_cpp_under_afl() {
        use hf_core::target::Sanitizer;
        let error = build_command(
            EngineKind::AflPlusPlus,
            TargetLanguage::Cpp,
            "fuzz_t",
            Sanitizer::Memory,
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("not admitted for C++ targets under AFL++"),
            "{error}"
        );
        assert!(error.contains("libFuzzer or honggfuzz"), "{error}");
    }

    /// libFuzzer records a `TSan` report by exit code and honggfuzz by the abort
    /// the runner requests. Under AFL++ a benign seed is reported as a race
    /// inside the forkserver runtime, so that pair stays rejected.
    #[test]
    fn build_command_maps_thread_sanitizer_on_libfuzzer_and_honggfuzz() {
        use hf_core::target::Sanitizer;
        for (engine, lang, compiler, args) in [
            (
                EngineKind::LibFuzzer,
                TargetLanguage::C,
                "clang",
                vec!["-fsanitize=fuzzer", "-fsanitize=thread", "-g"],
            ),
            (
                EngineKind::LibFuzzer,
                TargetLanguage::Cpp,
                "clang++",
                vec!["-fsanitize=fuzzer", "-fsanitize=thread", "-g"],
            ),
            (
                EngineKind::Honggfuzz,
                TargetLanguage::C,
                "hfuzz-cc",
                vec!["-fsanitize=thread", "-g"],
            ),
            (
                EngineKind::Honggfuzz,
                TargetLanguage::Cpp,
                "hfuzz-clang++",
                vec!["-fsanitize=thread", "-g"],
            ),
        ] {
            let command = build_command(engine, lang, "fuzz_t", Sanitizer::Thread).unwrap();
            assert_eq!(command.compiler, compiler);
            assert_eq!(command.args, args, "{engine:?} {lang:?}");
        }
        let error = build_command(
            EngineKind::AflPlusPlus,
            TargetLanguage::C,
            "fuzz_t",
            Sanitizer::Thread,
        )
        .unwrap_err();
        assert!(error.to_string().contains("AFL++"), "{error}");
        assert!(error.to_string().contains("forkserver"), "{error}");
    }

    #[test]
    fn build_command_rejects_a_sanitizer_less_build() {
        use hf_core::target::Sanitizer;
        for engine in [
            EngineKind::LibFuzzer,
            EngineKind::AflPlusPlus,
            EngineKind::Honggfuzz,
        ] {
            let none =
                build_command(engine, TargetLanguage::C, "fuzz_t", Sanitizer::None).unwrap_err();
            assert!(none.to_string().contains("sanitizer"), "{none}");
        }
    }

    #[test]
    fn build_command_rejects_non_address_sanitizers_for_rust() {
        use hf_core::target::Sanitizer;
        // cargo-fuzz (libfuzzer-sys) builds Rust targets with AddressSanitizer
        // only; rustc has no UBSan support on this path.
        let address = build_command(
            EngineKind::LibFuzzer,
            TargetLanguage::Rust,
            "fuzz_t",
            Sanitizer::Address,
        )
        .unwrap();
        assert_eq!(address.compiler, "cargo");
        for sanitizer in [
            Sanitizer::Undefined,
            Sanitizer::Memory,
            Sanitizer::Thread,
            Sanitizer::None,
        ] {
            let error = build_command(
                EngineKind::LibFuzzer,
                TargetLanguage::Rust,
                "fuzz_t",
                sanitizer,
            )
            .unwrap_err();
            assert!(error.to_string().contains("Rust"), "{error}");
            assert!(error.to_string().contains(sanitizer.as_str()), "{error}");
        }
    }

    #[test]
    fn build_command_rejects_a_sanitizer_choice_for_syzkaller() {
        use hf_core::target::Sanitizer;
        let error = build_command(
            EngineKind::Syzkaller,
            TargetLanguage::C,
            "fuzz_t",
            Sanitizer::Undefined,
        )
        .unwrap_err();
        assert!(error.to_string().contains("kernel"), "{error}");
    }

    #[test]
    fn cmplog_build_command_mirrors_the_main_afl_build() {
        use hf_core::target::Sanitizer;
        for lang in [TargetLanguage::C, TargetLanguage::Cpp] {
            let main =
                build_command(EngineKind::AflPlusPlus, lang, "fuzz_t", Sanitizer::Address).unwrap();
            let companion =
                cmplog_build_command(EngineKind::AflPlusPlus, lang, "fuzz_t", Sanitizer::Address)
                    .unwrap();
            assert_eq!(companion.compiler, main.compiler, "{lang:?}");
            assert_eq!(
                companion.args, main.args,
                "the companion is the same build, CmpLog env aside: {lang:?}"
            );
            assert_eq!(
                companion.output,
                PathBuf::from(format!("fuzz_t{}", hf_engine::afl::CMPLOG_BINARY_SUFFIX)),
                "{lang:?}"
            );
        }
    }

    #[test]
    fn cmplog_build_command_rejects_non_afl_engines_and_rust() {
        use hf_core::target::Sanitizer;
        for engine in [
            EngineKind::LibFuzzer,
            EngineKind::Honggfuzz,
            EngineKind::Syzkaller,
            EngineKind::GoNative,
        ] {
            let error =
                cmplog_build_command(engine, TargetLanguage::C, "fuzz_t", Sanitizer::Address)
                    .expect_err("CmpLog is an AFL++ instrumentation feature");
            assert!(error.to_string().contains("afl++"), "{error}");
        }
        let error = cmplog_build_command(
            EngineKind::AflPlusPlus,
            TargetLanguage::Rust,
            "fuzz_t",
            Sanitizer::Address,
        )
        .expect_err("afl++ cannot drive a Rust harness, so no CmpLog companion exists");
        assert!(error.to_string().contains("afl++"), "{error}");
    }

    /// A runtime whose compiles all succeed: it records each invocation's
    /// script and sandbox env, and materializes the output binary the script
    /// names so the compile step can digest it.
    struct CompanionRuntime {
        invocations: Mutex<Vec<(String, std::collections::HashMap<String, String>)>>,
        companion_exit: i32,
    }

    #[async_trait::async_trait]
    impl RuntimeAdapter for CompanionRuntime {
        async fn run_command(
            &self,
            _cmd: &[String],
            cwd: &Path,
            _limits: &hf_core::runtime::ResourceLimits,
        ) -> Result<hf_core::runtime::CommandResult, ClassifiedError> {
            Ok(hf_core::runtime::CommandResult {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
                workspace: cwd.to_path_buf(),
                termination: hf_core::runtime::CommandTermination::Completed,
            })
        }
        async fn run_command_opts(
            &self,
            cmd: &[String],
            cwd: &Path,
            limits: &hf_core::runtime::ResourceLimits,
            _opts: &hf_core::runtime::SandboxOptions,
        ) -> Result<hf_core::runtime::CommandResult, ClassifiedError> {
            let script = cmd.join(" ");
            self.invocations
                .lock()
                .expect("invocations lock")
                .push((script.clone(), limits.env.clone()));
            // The script compiles to /tmp and copies to /work; materialize the
            // named output on the host workspace the way the real sandbox does.
            let marker = "-o /tmp/";
            let at = script.find(marker).expect("compile script names -o /tmp");
            let name = script[at + marker.len()..]
                .split_whitespace()
                .next()
                .expect("output name")
                .trim_matches('\'')
                .to_owned();
            std::fs::write(cwd.join(&name), format!("binary:{name}")).unwrap();
            let companion = name.ends_with(hf_engine::afl::CMPLOG_BINARY_SUFFIX);
            Ok(hf_core::runtime::CommandResult {
                exit_code: if companion { self.companion_exit } else { 0 },
                stdout: String::new(),
                stderr: if companion && self.companion_exit != 0 {
                    "afl-llvm-pass: CmpLog instrumentation unavailable".to_owned()
                } else {
                    String::new()
                },
                workspace: cwd.to_path_buf(),
                termination: hf_core::runtime::CommandTermination::Completed,
            })
        }
        async fn write_file(&self, path: &Path, content: &str) -> Result<(), ClassifiedError> {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(path, content).unwrap();
            Ok(())
        }
        async fn read_file(&self, _path: &Path) -> Result<String, ClassifiedError> {
            Ok(String::new())
        }
    }

    fn cmplog_harness() -> Harness {
        Harness {
            id: uuid::Uuid::nil(),
            target_id: uuid::Uuid::nil(),
            engine: EngineKind::AflPlusPlus,
            source: "int LLVMFuzzerTestOneInput(const uint8_t*d,size_t n){return 0;}".to_owned(),
            language: TargetLanguage::C,
            build_cmd: build_command(
                EngineKind::AflPlusPlus,
                TargetLanguage::C,
                "fuzz_t",
                hf_core::target::Sanitizer::Address,
            )
            .unwrap(),
            sanitizer: hf_core::target::Sanitizer::Address,
            status: HarnessStatus::Draft,
            smoke_run: None,
            custom_mutator: None,
            cmplog: Some(hf_core::harness::CmpLogCompanion {
                build_cmd: cmplog_build_command(
                    EngineKind::AflPlusPlus,
                    TargetLanguage::C,
                    "fuzz_t",
                    hf_core::target::Sanitizer::Address,
                )
                .unwrap(),
                binary_sha256: None,
            }),
        }
    }

    #[tokio::test]
    async fn try_compile_builds_the_cmplog_companion_with_the_cmplog_env() {
        use sha2::{Digest as _, Sha256};

        let dir = tempfile::tempdir().unwrap();
        let rt = CompanionRuntime {
            invocations: Mutex::new(Vec::new()),
            companion_exit: 0,
        };
        let result = try_compile(cmplog_harness(), &rt, dir.path())
            .await
            .expect("infra ok");
        let CompileResult::Ok(harness) = result else {
            panic!("expected a compiled harness")
        };
        assert_eq!(harness.status, HarnessStatus::Compiled);

        let invocations = rt.invocations.lock().expect("invocations lock");
        assert_eq!(
            invocations.len(),
            2,
            "main build plus one companion build: {invocations:?}"
        );
        let (main_script, main_env) = &invocations[0];
        let (companion_script, companion_env) = &invocations[1];
        assert!(
            !main_env.contains_key("AFL_LLVM_CMPLOG"),
            "the main build must not be a CmpLog build: {main_env:?}"
        );
        assert_eq!(
            companion_env.get("AFL_LLVM_CMPLOG").map(String::as_str),
            Some("1"),
            "the companion build sets AFL_LLVM_CMPLOG=1: {companion_env:?}"
        );
        assert!(main_script.contains("afl-clang-fast"), "{main_script}");
        assert!(
            companion_script.contains("afl-clang-fast"),
            "{companion_script}"
        );
        assert!(
            companion_script.contains("fuzz_t.cmplog"),
            "{companion_script}"
        );
        drop(invocations);

        let companion = harness.cmplog.expect("companion record");
        let companion_path = dir.path().join("fuzz_t.cmplog");
        assert_eq!(companion.build_cmd.output, companion_path);
        let expected = format!("{:x}", Sha256::digest(b"binary:fuzz_t.cmplog"));
        assert_eq!(
            companion.binary_sha256.as_deref(),
            Some(expected.as_str()),
            "the revision records the exact companion build's digest"
        );
    }

    #[tokio::test]
    async fn try_compile_refuses_a_cmplog_companion_for_a_non_afl_harness() {
        let dir = tempfile::tempdir().unwrap();
        let rt = CompanionRuntime {
            invocations: Mutex::new(Vec::new()),
            companion_exit: 0,
        };
        let mut harness = cmplog_harness();
        harness.engine = EngineKind::LibFuzzer;
        harness.build_cmd = build_command(
            EngineKind::LibFuzzer,
            TargetLanguage::C,
            "fuzz_t",
            hf_core::target::Sanitizer::Address,
        )
        .unwrap();
        let error = try_compile(harness, &rt, dir.path())
            .await
            .expect_err("a non-AFL++ harness cannot carry a CmpLog companion");
        assert!(error.to_string().contains("afl++"), "{error}");
        assert!(
            rt.invocations.lock().expect("invocations lock").is_empty(),
            "the refusal happens before any sandbox command"
        );
    }

    #[tokio::test]
    async fn try_compile_refuses_a_cmplog_companion_on_the_rust_path() {
        // The Rust build path is engine-agnostic (cargo-fuzz): a companion
        // record on a Rust harness would be silently dropped there, so the
        // operation refuses it even when the engine says afl++.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Cargo.toml"), "[package]\nname = \"t\"\n").unwrap();
        let rt = CompanionRuntime {
            invocations: Mutex::new(Vec::new()),
            companion_exit: 0,
        };
        let mut harness = cmplog_harness();
        harness.language = TargetLanguage::Rust;
        let error = try_compile(harness, &rt, dir.path())
            .await
            .expect_err("a Rust harness cannot carry a CmpLog companion");
        assert!(error.to_string().contains("CmpLog"), "{error}");
        assert!(
            rt.invocations.lock().expect("invocations lock").is_empty(),
            "the refusal happens before any sandbox command"
        );
    }

    #[tokio::test]
    async fn try_compile_reports_the_companion_compile_failure() {
        let dir = tempfile::tempdir().unwrap();
        let rt = CompanionRuntime {
            invocations: Mutex::new(Vec::new()),
            companion_exit: 1,
        };
        let result = try_compile(cmplog_harness(), &rt, dir.path())
            .await
            .expect("infra ok");
        match result {
            CompileResult::Failed(failure) => {
                assert_eq!(failure.exit_code, 1);
                assert!(
                    failure
                        .diagnostics()
                        .contains("CmpLog instrumentation unavailable"),
                    "the companion's diagnostics reach the caller: {}",
                    failure.diagnostics()
                );
            }
            CompileResult::Ok(_) => panic!("a failed companion compile is not a compiled harness"),
        }
    }

    #[test]
    fn counts_libfuzzer_crash_artifacts() {
        // One crash: an artifact-save line plus a SUMMARY line. Must count as
        // exactly 1, not 2 -- the SUMMARY line is part of the same crash.
        let log =
            "Test unit written to ./crash-abc\nSUMMARY: AddressSanitizer: heap-buffer-overflow";
        assert_eq!(parse_crashes(log), 1);

        // Two distinct saved artifacts => 2, even amid extra signal lines.
        let two = "==ERROR: AddressSanitizer: heap-buffer-overflow\n\
                   Test unit written to ./crash-abc\n\
                   SUMMARY: AddressSanitizer: heap-buffer-overflow\n\
                   Test unit written to ./crash-def\n\
                   SUMMARY: AddressSanitizer: heap-buffer-overflow";
        assert_eq!(parse_crashes(two), 2);

        // A finding with no per-artifact line still reports at least one.
        let no_artifact = "==1== ERROR: AddressSanitizer: SEGV on unknown address";
        assert_eq!(parse_crashes(no_artifact), 1);
    }

    #[test]
    fn clean_afl_and_honggfuzz_smoke_reports_zero_crashes() {
        // A clean AFL++/honggfuzz run prints crash *labels* on every status
        // tick. None of these are real crashes; a clean smoke run must report 0
        // so the harness is promoted (it was previously marked Failed).
        let afl = "\
american fuzzy lop ++4.0
 last uniq crash : none seen yet
   uniq crashes : 0
    saved crashes : 0
   exec speed : 1234/sec";
        assert_eq!(parse_crashes(afl), 0);

        let honggfuzz = "\
Iterations : 12345
     Crashes : 0 (unique: 0, blacklist: 0, verified: 0)
    Timeouts : 0
 Corpus Size : 42";
        assert_eq!(parse_crashes(honggfuzz), 0);
    }

    #[test]
    fn smoke_artifacts_use_engine_specific_crash_names() {
        let out = tempfile::tempdir().unwrap();
        std::fs::write(out.path().join("coverage-corpus-entry"), b"coverage").unwrap();
        std::fs::write(out.path().join("HONGGFUZZ.REPORT.TXT"), b"report").unwrap();
        assert_eq!(count_smoke_artifacts(EngineKind::Honggfuzz, out.path()), 0);

        std::fs::write(out.path().join("SIGSEGV.PC.1234.fuzz"), b"crash").unwrap();
        assert_eq!(count_smoke_artifacts(EngineKind::Honggfuzz, out.path()), 1);

        let afl_crashes = out.path().join("default/crashes");
        std::fs::create_dir_all(&afl_crashes).unwrap();
        std::fs::write(afl_crashes.join("README.txt"), b"metadata").unwrap();
        assert_eq!(
            count_smoke_artifacts(EngineKind::AflPlusPlus, out.path()),
            0
        );
        // ':' is illegal on NTFS; the counter only distinguishes README.txt.
        std::fs::write(afl_crashes.join("id_000001,sig_06"), b"crash").unwrap();
        assert_eq!(
            count_smoke_artifacts(EngineKind::AflPlusPlus, out.path()),
            1
        );
    }

    #[test]
    fn sh_quote_wraps_and_escapes() {
        assert_eq!(sh_quote("simple.c"), "'simple.c'");
        // A single quote is rendered as the standard '\'' break-out sequence.
        assert_eq!(sh_quote("a'b"), "'a'\\''b'");
        // Shell metacharacters are inert inside single quotes.
        assert_eq!(sh_quote("a; rm -rf /"), "'a; rm -rf /'");
    }

    fn smoke_command_config(
        engine: EngineKind,
        duration_secs: u64,
    ) -> hf_core::engine::FuzzRunConfig {
        hf_core::engine::FuzzRunConfig {
            harness_id: uuid::Uuid::nil(),
            engine,
            duration: Some(std::time::Duration::from_secs(duration_secs)),
            max_mem_mb: 3072,
            max_cpus: 3,
            seed_corpus: None,
            sanitizer: hf_core::target::Sanitizer::Address,
            env: Vec::new(),
            extra_args: Vec::new(),
            seed: None,
            replay_of: None,
            input_manifest_sha256: None,
            input_timeout: None,
            resume: false,
            cmplog: false,
            stdin_input: false,
            fuzz_test: None,
        }
    }

    #[test]
    fn smoke_command_libfuzzer_runs_binary_directly() {
        let config = smoke_command_config(EngineKind::LibFuzzer, SMOKE_SECS);
        let cmd = smoke_command(
            EngineKind::LibFuzzer,
            "/work/fuzz",
            "/work/corpus",
            "/work/out",
            &config,
        )
        .unwrap();
        // The real libFuzzer adapter argv for the same single-instance
        // config: self-limit, artifact prefix, value profile, final counters
        // (so a smoke that crashes at once still reports its executions), the
        // RSS limit held under the sandbox memory limit (so libFuzzer reports
        // the leak instead of the kernel killing it), and the corpus
        // positional.
        assert_eq!(
            cmd,
            vec![
                "/work/fuzz",
                "-max_total_time=60",
                "-artifact_prefix=/work/out/",
                "-use_value_profile=1",
                "-print_final_stats=1",
                "-rss_limit_mb=2304",
                "/work/corpus",
            ]
        );
    }

    #[test]
    fn smoke_command_libfuzzer_honors_the_resolved_config() {
        // A libFuzzer smoke must qualify the argv the campaign will run: an
        // operator-supplied dictionary, a pinned seed, and the per-input
        // timeout already reach the AFL++/honggfuzz/Go smoke paths through
        // their adapter builders; the libFuzzer arm must not drop them.
        let mut config = smoke_command_config(EngineKind::LibFuzzer, SMOKE_SECS);
        config.extra_args = vec!["-dict=/work/fuzz.dict".to_owned()];
        config.seed = Some(4242);
        config.input_timeout = Some(std::time::Duration::from_millis(1500));
        let cmd = smoke_command(
            EngineKind::LibFuzzer,
            "/work/fuzz",
            "/work/corpus",
            "/work/out",
            &config,
        )
        .unwrap();
        assert!(
            cmd.contains(&"-dict=/work/fuzz.dict".to_owned()),
            "dict must reach the smoke argv: {cmd:?}"
        );
        assert!(
            cmd.contains(&"-seed=4242".to_owned()),
            "pinned seed must reach the smoke argv: {cmd:?}"
        );
        assert!(
            cmd.contains(&"-timeout=2".to_owned()),
            "1500 ms per-input timeout rounds up to 2 s: {cmd:?}"
        );
    }

    #[test]
    fn smoke_command_afl_uses_afl_fuzz_driver() {
        let config = smoke_command_config(EngineKind::AflPlusPlus, SMOKE_SECS);
        let cmd = smoke_command(
            EngineKind::AflPlusPlus,
            "/work/fuzz",
            "/work/corpus",
            "/work/out",
            &config,
        )
        .unwrap();
        assert_eq!(cmd.first().map(String::as_str), Some("afl-fuzz"));
        // Bounded smoke duration and the binary after the `--` separator.
        assert!(
            cmd.windows(2).any(|w| w == ["-V", "60"]),
            "no -V 60: {cmd:?}"
        );
        assert!(
            cmd.contains(&"/work/corpus".to_owned()),
            "no corpus: {cmd:?}"
        );
        let dd = cmd.iter().position(|a| a == "--").expect("no -- separator");
        assert_eq!(cmd.get(dd + 1).map(String::as_str), Some("/work/fuzz"));
    }

    #[test]
    fn smoke_command_honggfuzz_uses_honggfuzz_driver() {
        let config = smoke_command_config(EngineKind::Honggfuzz, SMOKE_SECS);
        let cmd = smoke_command(
            EngineKind::Honggfuzz,
            "/work/fuzz",
            "/work/corpus",
            "/work/out",
            &config,
        )
        .unwrap();
        assert_eq!(cmd.first().map(String::as_str), Some("honggfuzz"));
        assert!(
            cmd.contains(&"--run_time=60".to_owned()),
            "no bounded run_time: {cmd:?}"
        );
        assert!(cmd.contains(&"/work/fuzz".to_owned()), "no binary: {cmd:?}");
    }

    #[test]
    fn smoke_command_syzkaller_is_rejected() {
        // Syzkaller fuzzes a kernel image, not a userspace harness binary.
        let config = smoke_command_config(EngineKind::Syzkaller, SMOKE_SECS);
        let err = smoke_command(
            EngineKind::Syzkaller,
            "/work/fuzz",
            "/work/corpus",
            "/work/out",
            &config,
        );
        assert!(err.is_err());
    }
}
