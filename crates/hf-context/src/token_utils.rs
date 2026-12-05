//! Shared token estimation utilities.

/// Estimate the token count of a string (~4 chars/token heuristic).
#[must_use]
pub fn estimate_tokens(text: &str) -> usize {
    text.len().div_ceil(4)
}
