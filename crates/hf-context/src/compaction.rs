//! Compaction engine: summarizes older messages to reclaim context window space.
//!
//! Design reference: context-session-design.md §Compaction
//!
//! A single LLM call summarizes all old messages; identifiers (URLs, e-mail
//! addresses, file paths) missing from the summary are logged.

use std::fmt::Write;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Configuration types
// ---------------------------------------------------------------------------

/// Compaction configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompactionConfig {
    /// Number of recent messages to retain (not compacted).
    #[serde(default = "default_retain_window")]
    pub retain_window: usize,
    /// Maximum retry attempts for LLM calls.
    #[serde(default = "default_max_retries")]
    pub max_retries: u32,
}

fn default_retain_window() -> usize {
    10
}

fn default_max_retries() -> u32 {
    3
}

impl Default for CompactionConfig {
    fn default() -> Self {
        Self {
            retain_window: default_retain_window(),
            max_retries: default_max_retries(),
        }
    }
}

// ---------------------------------------------------------------------------
// Result
// ---------------------------------------------------------------------------

/// Result of a compaction operation.
#[derive(Debug, Clone)]
pub struct CompactionResult {
    /// Summary replacing older messages.
    pub summary: String,
    /// Number of messages compacted.
    pub messages_compacted: usize,
    /// Estimated tokens saved.
    pub tokens_saved: usize,
    /// Estimated tokens in the summary.
    pub summary_tokens: usize,
}

// ---------------------------------------------------------------------------
// LLM trait for compaction
// ---------------------------------------------------------------------------

/// Trait for making LLM calls during compaction.
///
/// This is intentionally simple — it takes a prompt and returns text.
/// Implementations can wrap `ProviderPool` or provide mock responses.
#[async_trait]
pub trait CompactionLlm: Send + Sync {
    /// Send a compaction prompt and return the summary text.
    async fn summarize(&self, prompt: &str) -> Result<String, String>;
}

// ---------------------------------------------------------------------------
// Compaction engine
// ---------------------------------------------------------------------------

/// Compaction engine with LLM-based summarization and fallback.
pub struct CompactionEngine {
    pub config: CompactionConfig,
    llm: Option<Box<dyn CompactionLlm>>,
}

impl CompactionEngine {
    /// Create with default configuration (placeholder mode, no LLM).
    pub fn new() -> Self {
        Self {
            config: CompactionConfig::default(),
            llm: None,
        }
    }

    /// Create with custom configuration (placeholder mode, no LLM).
    pub fn with_config(config: CompactionConfig) -> Self {
        Self { config, llm: None }
    }

    /// Create with an LLM backend for real summarization.
    pub fn with_llm(config: CompactionConfig, llm: Box<dyn CompactionLlm>) -> Self {
        Self {
            config,
            llm: Some(llm),
        }
    }

    /// Compact a list of messages (synchronous fallback when no LLM).
    pub fn compact(&self, messages: &[String]) -> CompactionResult {
        self.compact_with_retain(messages, self.config.retain_window)
    }

    /// Compact with a custom retain window (synchronous fallback).
    pub fn compact_with_retain(
        &self,
        messages: &[String],
        retain_window: usize,
    ) -> CompactionResult {
        if messages.len() <= retain_window {
            return CompactionResult {
                summary: String::new(),
                messages_compacted: 0,
                tokens_saved: 0,
                summary_tokens: 0,
            };
        }

        let to_compact = messages.len() - retain_window;
        let compacted = &messages[..to_compact];

        // Fallback: simple placeholder summary.
        let summary = format!("[Compacted {to_compact} messages]");

        let original_tokens: usize = compacted.iter().map(|m| estimate_tokens(m)).sum();
        let summary_tokens = estimate_tokens(&summary);

        CompactionResult {
            summary,
            messages_compacted: to_compact,
            tokens_saved: original_tokens.saturating_sub(summary_tokens),
            summary_tokens,
        }
    }

    /// Compact with a custom retain window (async with LLM).
    ///
    /// Used by manual `/compact` to bypass the strict default retain window.
    /// Pass a smaller value (e.g. 2) so even short conversations can be
    /// compacted on demand.
    pub async fn compact_async_with_retain(
        &self,
        messages: &[String],
        retain_window: usize,
    ) -> CompactionResult {
        if messages.len() <= retain_window {
            return CompactionResult {
                summary: String::new(),
                messages_compacted: 0,
                tokens_saved: 0,
                summary_tokens: 0,
            };
        }

        let to_compact = messages.len() - retain_window;
        let compacted = &messages[..to_compact];
        let original_tokens: usize = compacted.iter().map(|m| estimate_tokens(m)).sum();

        let Some(llm) = &self.llm else {
            return self.compact_with_retain(messages, retain_window);
        };

        let summary = self.summarize_all(llm.as_ref(), compacted).await;

        let summary_tokens = estimate_tokens(&summary);

        CompactionResult {
            summary,
            messages_compacted: to_compact,
            tokens_saved: original_tokens.saturating_sub(summary_tokens),
            summary_tokens,
        }
    }

    /// Single LLM call for all messages.
    async fn summarize_all(&self, llm: &dyn CompactionLlm, messages: &[String]) -> String {
        let prompt = build_summarize_prompt(messages);
        self.call_with_retry_and_validate(llm, &prompt, messages)
            .await
    }

    /// Call LLM with retry and identifier validation.
    async fn call_with_retry_and_validate(
        &self,
        llm: &dyn CompactionLlm,
        prompt: &str,
        original_messages: &[String],
    ) -> String {
        let result = self.call_with_retry(llm, prompt, original_messages).await;

        match result {
            Some(summary) => {
                Self::validate_identifiers(original_messages, &summary);
                summary
            }
            // The summarizer failed all retries. Return an EMPTY summary rather
            // than a non-empty "[Compacted N messages -- LLM unavailable]"
            // placeholder: callers (e.g. the agent loop) skip compaction only on
            // an empty result, so a placeholder would silently overwrite the
            // real conversation history with content-free text. Empty means
            // "keep the raw messages".
            None => String::new(),
        }
    }

    /// Call the LLM with retry, rejecting any candidate that does not shrink
    /// `source`.
    ///
    /// A summary at or above the token cost of what it replaces is not a
    /// summary: accepting one spends a model call to make the conversation
    /// larger, and the caller would then swap real history for a more expensive
    /// paraphrase of it. The comparison is remeasured through the same token
    /// meter the caller uses for its budget, so the check and the pressure it
    /// relieves cannot disagree.
    ///
    /// Returning `None` after the bound is the loud failure: the caller's
    /// contract turns it into an empty summary, which means "keep the raw
    /// messages".
    async fn call_with_retry(
        &self,
        llm: &dyn CompactionLlm,
        prompt: &str,
        source: &[String],
    ) -> Option<String> {
        let source_tokens: usize = source.iter().map(|m| estimate_tokens(m)).sum();

        for attempt in 0..self.config.max_retries {
            match llm.summarize(prompt).await {
                Ok(summary) if !summary.trim().is_empty() => {
                    let summary_tokens = estimate_tokens(&summary);
                    if summary_tokens >= source_tokens {
                        tracing::warn!(
                            attempt,
                            summary_tokens,
                            source_tokens,
                            "compaction summary did not shrink its source; retrying"
                        );
                        continue;
                    }
                    tracing::debug!(attempt, "compaction LLM call succeeded");
                    return Some(summary);
                }
                Ok(_) => {
                    tracing::warn!(attempt, "compaction LLM returned empty summary");
                }
                Err(e) => {
                    tracing::warn!(attempt, error = %e, "compaction LLM call failed");
                }
            }
        }

        tracing::error!(
            max_retries = self.config.max_retries,
            source_tokens,
            "compaction produced no summary that shrinks its source; keeping raw messages"
        );
        None
    }

    /// Log identifiers from the original messages that the summary dropped.
    fn validate_identifiers(original_messages: &[String], summary: &str) {
        let identifiers = extract_identifiers(original_messages);
        let missing: Vec<&str> = identifiers
            .iter()
            .filter(|id| !summary.contains(id.as_str()))
            .map(std::string::String::as_str)
            .collect();
        if !missing.is_empty() {
            tracing::warn!(
                missing_count = missing.len(),
                "identifiers missing from compaction summary"
            );
        }
    }
}

impl Default for CompactionEngine {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

use crate::token_utils::estimate_tokens;

/// Build a summarization prompt.
fn build_summarize_prompt(messages: &[String]) -> String {
    let mut prompt = String::from(
        "Summarize the following conversation messages concisely. \
         Preserve all important details, decisions, code references, \
         file paths, URLs, and identifiers:\n\n",
    );
    for (i, msg) in messages.iter().enumerate() {
        let _ = writeln!(prompt, "Message {}: {msg}", i + 1);
    }
    prompt.push_str("\nSummary:");
    prompt
}

/// Extract identifiers (URLs, file paths) from messages using simple string ops.
fn extract_identifiers(messages: &[String]) -> Vec<String> {
    let mut identifiers = Vec::new();
    let combined = messages.join("\n");

    for word in combined.split_whitespace() {
        // URLs
        if word.starts_with("http://") || word.starts_with("https://") {
            identifiers.push(word.trim_end_matches([',', '.', ')']).to_string());
        }
        // Email-like
        if word.contains('@') && word.contains('.') && word.len() > 5 {
            identifiers.push(word.trim_end_matches([',', '.']).to_string());
        }
        // File paths
        if (word.contains('/') || word.starts_with("./") || word.starts_with("../"))
            && word.contains('.')
            && word.len() > 3
        {
            identifiers.push(word.trim_end_matches([',', '.']).to_string());
        }
    }

    identifiers.sort();
    identifiers.dedup();
    identifiers
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use super::*;

    // Mock LLM for testing.
    struct MockLlm {
        response: String,
        should_fail: bool,
    }

    #[async_trait]
    impl CompactionLlm for MockLlm {
        async fn summarize(&self, _prompt: &str) -> Result<String, String> {
            if self.should_fail {
                Err("mock error".to_string())
            } else {
                Ok(self.response.clone())
            }
        }
    }

    #[test]
    fn test_compact_below_retain_window() {
        let engine = CompactionEngine::new();
        let messages: Vec<String> = (0..5).map(|i| format!("msg {i}")).collect();
        let result = engine.compact(&messages);
        assert_eq!(result.messages_compacted, 0);
    }

    #[test]
    fn test_compact_above_retain_window() {
        let engine = CompactionEngine::new();
        let messages: Vec<String> = (0..20)
            .map(|i| format!("message {i} with some content"))
            .collect();
        let result = engine.compact(&messages);
        assert_eq!(result.messages_compacted, 10); // 20 - retain_window(10)
        assert!(result.tokens_saved > 0);
        assert!(result.summary.contains("Compacted"));
    }

    #[test]
    fn test_compact_custom_retain_window() {
        let config = CompactionConfig {
            retain_window: 5,
            ..Default::default()
        };
        let engine = CompactionEngine::with_config(config);
        let messages: Vec<String> = (0..10).map(|i| format!("msg {i}")).collect();
        let result = engine.compact(&messages);
        assert_eq!(result.messages_compacted, 5);
    }

    /// T-P3-04: Strict identifier policy validates identifiers.
    #[test]
    fn test_strict_identifier_validation() {
        let messages = vec![
            "Check https://example.com for details".to_string(),
            "Email user@test.com about the fix".to_string(),
        ];
        let identifiers = extract_identifiers(&messages);
        assert!(identifiers
            .iter()
            .any(|i| i.contains("https://example.com")));
        assert!(identifiers.iter().any(|i| i.contains("user@test.com")));

        // This should just log warnings, not panic.
        CompactionEngine::validate_identifiers(&messages, "A summary without identifiers.");
    }

    /// T-P3-05: LLM failure yields an EMPTY summary so callers keep raw history.
    #[tokio::test]
    async fn test_llm_failure_yields_empty_summary() {
        let llm = MockLlm {
            response: String::new(),
            should_fail: true,
        };
        let engine = CompactionEngine::with_llm(CompactionConfig::default(), Box::new(llm));
        let messages: Vec<String> = (0..20).map(|i| format!("message {i} content")).collect();
        let result = engine
            .compact_async_with_retain(&messages, CompactionConfig::default().retain_window)
            .await;

        // When the summarizer is unavailable the summary must be empty, NOT a
        // "[Compacted N messages -- LLM unavailable]" placeholder: callers skip
        // compaction only on an empty summary, so a non-empty placeholder would
        // silently overwrite the real conversation history with content-free text.
        assert!(
            result.summary.trim().is_empty(),
            "LLM-failure fallback must be an empty summary, got: {:?}",
            result.summary
        );
    }

    /// T-P3-06: Retry logic works (mock LLM failures).
    #[tokio::test]
    async fn test_retry_exhaustion() {
        let llm = MockLlm {
            response: String::new(),
            should_fail: true,
        };
        let config = CompactionConfig {
            max_retries: 2,
            ..Default::default()
        };
        let engine = CompactionEngine::with_config(config);

        let result = engine
            .call_with_retry(&llm, "test", &["some source text".to_owned()])
            .await;
        assert!(result.is_none());
    }

    // Counts calls so a retry bound can be asserted rather than inferred.
    struct CountingLlm {
        response: String,
        calls: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl CompactionLlm for CountingLlm {
        async fn summarize(&self, _prompt: &str) -> Result<String, String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.response.clone())
        }
    }

    fn source_messages() -> Vec<String> {
        (0..4)
            .map(|i| format!("message {i} carrying a modest amount of content"))
            .collect()
    }

    #[tokio::test]
    async fn a_summary_that_does_not_shrink_its_source_is_rejected() {
        // A "summary" at or above the cost of what it replaces is not a summary.
        // Accepting one spends a model call to make the conversation bigger.
        let messages = source_messages();
        let bloated = messages.join(" ").repeat(3);
        let engine = CompactionEngine::with_llm(
            CompactionConfig::default(),
            Box::new(MockLlm {
                response: bloated,
                should_fail: false,
            }),
        );

        let result = engine.compact_async_with_retain(&messages, 0).await;

        // Empty is the established "keep the raw messages" signal; see
        // call_with_retry_and_validate.
        assert!(
            result.summary.is_empty(),
            "a summary larger than its source was accepted: {:?}",
            result.summary
        );
    }

    #[tokio::test]
    async fn a_summary_that_shrinks_its_source_is_accepted() {
        let messages = source_messages();
        let engine = CompactionEngine::with_llm(
            CompactionConfig::default(),
            Box::new(MockLlm {
                response: "four messages about content".to_owned(),
                should_fail: false,
            }),
        );

        let result = engine.compact_async_with_retain(&messages, 0).await;

        assert_eq!(result.summary, "four messages about content");
    }

    #[tokio::test]
    async fn a_non_shrinking_summary_is_retried_to_the_bound_then_abandoned() {
        let messages = source_messages();
        let calls = Arc::new(AtomicUsize::new(0));
        let llm = CountingLlm {
            response: messages.join(" ").repeat(3),
            calls: Arc::clone(&calls),
        };
        let config = CompactionConfig {
            max_retries: 2,
            ..CompactionConfig::default()
        };
        let engine = CompactionEngine::with_llm(config, Box::new(llm));

        let result = engine.compact_async_with_retain(&messages, 0).await;

        assert!(result.summary.is_empty());
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "a non-shrinking summary must be retried to the bound, not accepted or retried forever"
        );
    }

    /// A conversation no longer than the window kept verbatim has nothing to
    /// compact, with or without a model.
    #[tokio::test]
    async fn a_conversation_inside_the_retain_window_is_left_alone() {
        let messages = vec!["first".to_owned(), "second".to_owned()];

        let result = CompactionEngine::default()
            .compact_async_with_retain(&messages, 2)
            .await;

        assert!(result.summary.is_empty());
        assert_eq!(result.messages_compacted, 0);
        assert_eq!(result.tokens_saved, 0);
        assert_eq!(result.summary_tokens, 0);
    }

    /// Without a model the asynchronous path gives what the plain one gives.
    #[tokio::test]
    async fn without_a_model_the_async_path_compacts_like_the_plain_one() {
        let messages: Vec<String> = (0..6).map(|i| format!("message number {i}")).collect();
        let engine = CompactionEngine::default();

        let plain = engine.compact_with_retain(&messages, 2);
        let result = engine.compact_async_with_retain(&messages, 2).await;

        assert_eq!(result.messages_compacted, 4);
        assert_eq!(result.messages_compacted, plain.messages_compacted);
        assert_eq!(result.summary, plain.summary);
    }
}
