//! hf-prompt: canonical prompt assembly and fuzzing prompt templates.
//!
//! - `render`: oxfuzz's fuzzing prompt renderers (harness, triage, ranking).
//! - `agent`: the invariant, token-budgeted system prompt used by `hf-agent`.
//! - `budget`: the byte-based token estimator and truncator shared with the
//!   system-prompt budget.
//! - `builtins`: the compile-time prompt sections embedded in the binary.

pub mod agent;

mod bug_report;
pub use bug_report::{
    render_bug_report_prompt, render_crash_site_section, BugReportEvidence,
    BUG_REPORT_PROMPT_VERSION, MAX_BUG_REPORT_FRAMES, MAX_BUG_REPORT_HARNESS_CHARS,
    MAX_BUG_REPORT_LOG_CHARS, MAX_CRASH_SITE_CHARS,
};

mod finding_repair;
pub use finding_repair::{
    render_finding_repair_section, FindingRepairEvidence, FindingRepairReason,
    FINDING_REPAIR_PROMPT_VERSION, MAX_FINDING_REPAIR_LOG_CHARS,
};

pub mod crash_verify;

pub use crash_verify::{render_crash_verify_prompt, CrashVerifyEvidence};

mod clang_compact;

pub mod render;

pub mod budget;
mod builtins;

pub use render::{
    clang_context_wrapper_bytes, clang_renderer_version, render_accepted_examples_section,
    render_ai_ranking_prompt, render_build_context_section, render_dictionary_prompt,
    render_harness_pre_execution_review_prompt, render_harness_prompt,
    render_harness_prompt_with_examples, render_harness_refine_prompt,
    render_harness_repair_prompt, render_persistent_harness_prompt,
    render_persistent_harness_prompt_with_examples, render_persistent_harness_refine_prompt,
    render_persistent_harness_repair_prompt, render_related_context_section,
    render_seed_prompt_with_context, render_target_calls_section, render_target_crate_note,
    render_target_header_note, render_target_source_section, render_target_usage_section,
    AcceptedExample, HarnessReviewFacts, ProjectHarness, PromptSizeError, RelatedContext,
    SeedFrontier, SeedPromptContext, TargetCall, TargetUsage, MAX_ACCEPTED_EXAMPLE_CHARS,
    MAX_RELATED_CONTEXT_CHARS, MAX_SEED_FRONTIER, MAX_SEED_SAMPLE_BYTES, MAX_SEED_SAMPLE_COUNT,
    MAX_TARGET_SOURCE_CHARS, MAX_TARGET_USAGE_CHARS, SEED_PROMPT_VERSION,
};

pub use agent::{build_agent_system_prompt, AgentPromptInput, AGENT_SYSTEM_PROMPT_TOKEN_BUDGET};

pub use budget::{estimate_tokens, truncate_to_budget};

pub use render::render_clang_context;
