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

/// The root key every filter path starts from: a filter only sees the payload.
const PAYLOAD_PREFIX: &str = "payload.";

impl EventFilter {
    /// Check that this filter can match some payload.
    ///
    /// # Errors
    /// Returns a message when `field` is not a dot path below `payload`, or
    /// `pattern` is not a glob that [`Self::matches`] can compile.
    pub fn validate(&self) -> Result<(), String> {
        let path = self.field.strip_prefix(PAYLOAD_PREFIX);
        if !path.is_some_and(|path| path.split('.').all(|part| !part.trim().is_empty())) {
            return Err(format!(
                "filter field must be a dot path below the payload, such as \
                 payload.target: {:?}",
                self.field
            ));
        }
        self.compile()
            .map(drop)
            .map_err(|error| format!("invalid filter pattern: {error}"))
    }

    /// The one glob compilation, shared so validation and matching agree.
    fn compile(&self) -> Result<globset::GlobMatcher, globset::Error> {
        globset::GlobBuilder::new(&self.pattern)
            .build()
            .map(|glob| glob.compile_matcher())
    }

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
        self.compile().is_ok_and(|matcher| matcher.is_match(&text))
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

    fn filter(field: &str, pattern: &str) -> EventFilter {
        EventFilter {
            field: field.to_owned(),
            pattern: pattern.to_owned(),
        }
    }

    #[test]
    fn validate_accepts_a_payload_path_with_a_glob() {
        assert_eq!(filter("payload.target", "parse_*").validate(), Ok(()));
        assert_eq!(filter("payload.a.b", "{x,y}").validate(), Ok(()));
    }

    #[test]
    fn validate_rejects_filters_that_could_never_match() {
        for field in ["", " ", "payload", "target", "payload.", "payload..a"] {
            let error = filter(field, "*").validate().unwrap_err();
            assert!(error.contains("field"), "{field:?}: {error}");
        }
        let error = filter("payload.target", "[unclosed")
            .validate()
            .unwrap_err();
        assert!(error.contains("pattern"), "{error}");
    }
}
