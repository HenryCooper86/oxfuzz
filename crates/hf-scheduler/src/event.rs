//! Payload filters for event-driven schedules.

use serde::{Deserialize, Serialize};

/// Filter for event payloads.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventFilter {
    /// Field path to match (e.g., "payload.path").
    pub field: String,
    /// Glob pattern to match against the field value.
    pub pattern: String,
}

impl EventFilter {
    /// Whether the filter's glob matches the event payload.
    ///
    /// `field` is a dot-path resolved from the event root (so `payload.target`
    /// reads the event payload's `target` field). String, number, and boolean
    /// fields match against their text form; missing fields, structured
    /// values, and invalid globs never match.
    #[must_use]
    pub fn matches(&self, payload: Option<&serde_json::Value>) -> bool {
        let root = serde_json::json!({ "payload": payload });
        let text =
            crate::params::resolve_json_path(&root, &self.field).and_then(|value| match value {
                serde_json::Value::String(s) => Some(s),
                serde_json::Value::Number(n) => Some(n.to_string()),
                serde_json::Value::Bool(b) => Some(b.to_string()),
                _ => None,
            });
        let Some(text) = text else {
            return false;
        };
        // Events are rare (crash found, run terminated), so compiling the glob
        // per match beats caching a compiled set per schedule.
        globset::GlobBuilder::new(&self.pattern)
            .build()
            .is_ok_and(|glob| glob.compile_matcher().is_match(&text))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_filter_glob_matches_payload_field() {
        let filter = EventFilter {
            field: "payload.target".to_owned(),
            pattern: "parse_*".to_owned(),
        };
        let payload = serde_json::json!({"target": "parse_input"});
        assert!(filter.matches(Some(&payload)));
    }

    #[test]
    fn event_filter_rejects_non_matching_and_missing_fields() {
        let filter = EventFilter {
            field: "payload.target".to_owned(),
            pattern: "parse_*".to_owned(),
        };
        let other = serde_json::json!({"target": "render_frame"});
        assert!(!filter.matches(Some(&other)));
        let missing = serde_json::json!({"crashes": 1});
        assert!(!filter.matches(Some(&missing)));
        assert!(!filter.matches(None));
    }

    #[test]
    fn event_filter_matches_scalar_values_by_their_text() {
        let filter = EventFilter {
            field: "payload.crashes".to_owned(),
            pattern: "*".to_owned(),
        };
        let payload = serde_json::json!({"crashes": 3});
        assert!(filter.matches(Some(&payload)));
    }

    #[test]
    fn event_filter_invalid_glob_never_matches() {
        let filter = EventFilter {
            field: "payload.target".to_owned(),
            pattern: "[unclosed".to_owned(),
        };
        let payload = serde_json::json!({"target": "parse_input"});
        assert!(!filter.matches(Some(&payload)));
    }
}
