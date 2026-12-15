//! Fuzz harnesses a project ships, run as the project wrote them.
//!
//! See `docs/design/harness-generation-design.md` section 2.1.

use std::io::Read as _;

use hf_core::c_unit::{persistent_engine, LIBFUZZER_ENTRY};
use hf_core::engine::EngineKind;
use hf_core::error::ClassifiedError;
use hf_core::harness::{DraftGenerator, HarnessDraft};
use hf_core::target::{Sanitizer, TargetCandidate, TargetKind, TargetLanguage};

use super::{harness_binary_name, MAX_PREPARED_HARNESS_SOURCE_BYTES};

/// Whether `candidate` is a harness the project ships.
pub(super) fn is_shipped(candidate: &TargetCandidate) -> bool {
    candidate.kind == TargetKind::ShippedHarness
}

/// Whether `candidate` is a shipped C or C++ harness, whose draft is the file
/// itself. The managed engines start from a fixed template that calls the
/// shipped entry point, so theirs comes from that language's template.
pub(super) fn is_native(candidate: &TargetCandidate) -> bool {
    is_shipped(candidate) && matches!(candidate.language, TargetLanguage::C | TargetLanguage::Cpp)
}

/// The exact source of a shipped harness.
///
/// # Errors
/// Returns [`ClassifiedError::Validation`] when the file leaves the project,
/// is larger than a supplied harness may be, or is not UTF-8.
pub(super) fn read_source(candidate: &TargetCandidate) -> Result<String, ClassifiedError> {
    let refuse = |reason: String| {
        ClassifiedError::Validation(format!(
            "the project's own harness {} {reason}",
            candidate.relative_file()
        ))
    };
    let root = std::fs::canonicalize(&candidate.project_root)
        .map_err(|error| refuse(format!("cannot be read: {error}")))?;
    let path = std::fs::canonicalize(root.join(&candidate.location.file))
        .map_err(|error| refuse(format!("cannot be read: {error}")))?;
    if !path.starts_with(&root) {
        return Err(refuse("is outside the project".to_owned()));
    }
    let limit = MAX_PREPARED_HARNESS_SOURCE_BYTES;
    let mut bytes = Vec::new();
    std::fs::File::open(&path)
        .and_then(|file| file.take(limit as u64 + 1).read_to_end(&mut bytes))
        .map_err(|error| refuse(format!("cannot be read: {error}")))?;
    if bytes.len() > limit {
        return Err(refuse(format!("is larger than {limit} bytes")));
    }
    String::from_utf8(bytes).map_err(|_| refuse("is not UTF-8 text".to_owned()))
}

/// Whether `source` is a shipped harness exactly as the project wrote it.
pub(crate) fn is_unchanged(candidate: &TargetCandidate, source: &str) -> bool {
    // Swallowed: a file that cannot be read is not shown to be unchanged.
    is_native(candidate) && read_source(candidate).is_ok_and(|shipped| shipped == source)
}

/// The project file a managed language's fixed template starts for this
/// candidate. `None` for a candidate that is no shipped harness, and for a C or
/// C++ one, whose draft is the file itself.
pub(super) fn started_file(candidate: &TargetCandidate) -> Option<hf_prompt::ProjectHarness> {
    if !is_shipped(candidate) || is_native(candidate) {
        return None;
    }
    // Swallowed: without the text nothing is stated about the file, and the
    // reviewer then judges the template alone, as for any other harness.
    let source = read_source(candidate).ok()?;
    Some(hf_prompt::ProjectHarness {
        file: candidate.relative_file(),
        source,
    })
}

/// The one engine a shipped harness can run under, when it owns that engine's
/// loop. `None` for every other candidate.
///
/// # Errors
/// See [`read_source`].
pub(super) fn required_engine(
    candidate: &TargetCandidate,
) -> Result<Option<EngineKind>, ClassifiedError> {
    if !is_native(candidate) || candidate.symbol == LIBFUZZER_ENTRY {
        return Ok(None);
    }
    Ok(persistent_engine(&read_source(candidate)?))
}

/// The draft of a shipped harness: the file itself.
///
/// # Errors
/// Returns [`ClassifiedError::Validation`] for an unreadable file, or for an
/// engine that cannot run the harness's own loop.
pub(super) fn draft(
    candidate: &TargetCandidate,
    engine: EngineKind,
    sanitizer: Sanitizer,
) -> Result<HarnessDraft, ClassifiedError> {
    let source = read_source(candidate)?;
    if let Some(required) = persistent_engine(&source).filter(|required| *required != engine) {
        return Err(ClassifiedError::Validation(format!(
            "{} is a fuzz harness with its own {} loop, so only {} can run it",
            candidate.relative_file(),
            required.as_str(),
            required.as_str()
        )));
    }
    let build_cmd = hf_harness::build_command_for_source(
        engine,
        candidate.language,
        &harness_binary_name(&candidate.symbol),
        sanitizer,
        &source,
    )?;
    Ok(HarnessDraft {
        target_id: candidate.id,
        engine,
        source,
        rationale: candidate.rationale.clone(),
        build_cmd,
        generator: DraftGenerator::Shipped,
    })
}

/// The repair passes and model use a build of `candidate` may spend. A
/// shipped harness is never rewritten.
pub(super) fn repair_budget(candidate: &TargetCandidate, requested: usize) -> usize {
    if is_shipped(candidate) {
        0
    } else {
        requested
    }
}
