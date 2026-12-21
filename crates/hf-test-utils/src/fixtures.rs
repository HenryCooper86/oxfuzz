//! Factory functions for creating test data.

use hf_core::provider::{ChatResponse, FinishReason};
use hf_core::types::{Message, Role, TokenUsage};

/// Create a user message with the given content.
#[must_use]
pub fn make_user_message(content: &str) -> Message {
    Message {
        message_id: hf_core::types::generate_message_id(),
        role: Role::User,
        content: content.into(),
        tool_call_id: None,
        tool_calls: vec![],
        timestamp: hf_core::types::now(),
        metadata: serde_json::Value::Null,
    }
}

/// Create an assistant message with the given content.
#[must_use]
pub fn make_assistant_message(content: &str) -> Message {
    Message {
        message_id: hf_core::types::generate_message_id(),
        role: Role::Assistant,
        content: content.into(),
        tool_call_id: None,
        tool_calls: vec![],
        timestamp: hf_core::types::now(),
        metadata: serde_json::Value::Null,
    }
}

/// Create a successful chat response.
#[must_use]
pub fn make_chat_response(content: &str) -> ChatResponse {
    ChatResponse {
        id: uuid::Uuid::new_v4().to_string(),
        model: "test-model".into(),
        content: Some(content.into()),
        reasoning_content: None,
        tool_calls: vec![],
        usage: TokenUsage {
            input_tokens: 10,
            output_tokens: 20,
            cache_read_tokens: None,
            cache_write_tokens: None,
            ..Default::default()
        },
        finish_reason: FinishReason::Stop,
        raw_request: None,
        raw_response: None,
        provider_id: None,
        generated_images: vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_make_user_message() {
        let msg = make_user_message("hello");
        assert_eq!(msg.role, Role::User);
        assert_eq!(msg.content, "hello");
    }

    #[test]
    fn test_make_chat_response() {
        let resp = make_chat_response("output");
        assert_eq!(resp.content.as_deref(), Some("output"));
        assert_eq!(resp.usage.total(), 30);
    }
}
