//! Google Gemini provider backend.
//!
//! Implements the Gemini generateContent API format with:
//! - `contents` array with `parts` structure
//! - System instructions via `system_instruction` field
//! - `x-goog-api-key` header authentication
//! - Streaming support via SSE (generateContent?alt=sse)

use async_trait::async_trait;

use reqwest::Client;
use serde::{Deserialize, Serialize};
use tracing::instrument;

use std::collections::VecDeque;

use crate::config::HttpProtocol;
use crate::inter_stream::InterStreamEvent;
use hf_core::provider::{
    ChatRequest, ChatResponse, ChatStreamResponse, FinishReason, GeneratedImage, LlmProvider,
    ProviderCapability, ProviderError, ProviderMetadata, ProviderType, RequestMode,
    ToolCallingMode,
};
use hf_core::types::ToolCallRequest;
use hf_core::types::{ProviderId, TokenUsage};

const GEMINI_API_URL: &str = "https://generativelanguage.googleapis.com/v1beta";

/// Google Gemini provider.
pub struct GeminiProvider {
    client: Client,
    response_body_limits: hf_core::provider::ResponseBodyLimits,
    response_stream_limits: hf_core::provider::ResponseStreamLimits,
    api_key: String,
    base_url: String,
    custom_headers: reqwest::header::HeaderMap,
    metadata: ProviderMetadata,
}

impl std::fmt::Debug for GeminiProvider {
    // Hand-written so the plaintext `api_key` is never printed via `{:?}`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeminiProvider")
            .field("client", &self.client)
            .field("response_body_limits", &self.response_body_limits)
            .field("response_stream_limits", &self.response_stream_limits)
            .field("api_key", &"<redacted>")
            .field("base_url", &self.base_url)
            .field("custom_headers", &self.custom_headers)
            .field("metadata", &self.metadata)
            .finish()
    }
}

impl GeminiProvider {
    /// Apply an explicitly resolved receive budget before issuing requests.
    #[must_use]
    pub fn with_response_body_limits(
        mut self,
        limits: hf_core::provider::ResponseBodyLimits,
    ) -> Self {
        self.response_body_limits = limits;
        self
    }

    /// Set validated byte budgets for successful streamed responses.
    #[must_use]
    pub fn with_response_stream_limits(
        mut self,
        limits: hf_core::provider::ResponseStreamLimits,
    ) -> Self {
        self.response_stream_limits = limits;
        self
    }

    /// Create a new Gemini provider.
    pub fn new(
        id: &str,
        model: &str,
        api_key: String,
        base_url: Option<String>,
        proxy_url: Option<String>,
        tags: Vec<String>,
        capabilities: Vec<ProviderCapability>,
        max_concurrency: usize,
        context_window: usize,
        tool_calling_mode: ToolCallingMode,
    ) -> Result<Self, crate::error::ProviderPoolError> {
        let headers = std::collections::HashMap::new();
        Self::with_headers(
            id,
            model,
            api_key,
            base_url,
            proxy_url,
            tags,
            capabilities,
            max_concurrency,
            context_window,
            tool_calling_mode,
            &headers,
            HttpProtocol::Http1,
        )
    }

    /// Create a new Gemini provider with additional HTTP headers.
    pub fn with_headers<S: std::hash::BuildHasher>(
        id: &str,
        model: &str,
        api_key: String,
        base_url: Option<String>,
        proxy_url: Option<String>,
        tags: Vec<String>,
        capabilities: Vec<ProviderCapability>,
        max_concurrency: usize,
        context_window: usize,
        tool_calling_mode: ToolCallingMode,
        headers: &std::collections::HashMap<String, String, S>,
        http_protocol: HttpProtocol,
    ) -> Result<Self, crate::error::ProviderPoolError> {
        let base_url = base_url.unwrap_or_else(|| GEMINI_API_URL.to_string());
        let custom_headers = crate::http_headers::custom_header_map(headers).unwrap_or_else(
            |message| {
                tracing::warn!(provider_id = %id, error = %message, "Ignoring invalid provider custom headers");
                reqwest::header::HeaderMap::default()
            },
        );

        Ok(Self {
            response_body_limits: crate::response_body::resolve_default_limits(),
            response_stream_limits: crate::sse::resolve_default_limits(),
            client: crate::http_headers::provider_http_client(http_protocol, proxy_url)?,
            api_key,
            base_url,
            custom_headers,
            metadata: ProviderMetadata {
                id: ProviderId::from_string(id),
                provider_type: ProviderType::Gemini,
                model: model.to_string(),
                tags,
                capabilities,
                max_concurrency,
                context_window,
                cost_per_1k_input: 0.0,
                cost_per_1k_output: 0.0,
                tool_calling_mode,
            },
        })
    }

    /// Build the generateContent URL (non-streaming).
    fn generate_url(&self) -> String {
        format!(
            "{}/models/{}:generateContent",
            self.base_url.trim_end_matches('/'),
            self.metadata.model
        )
    }

    /// Build the streamGenerateContent URL.
    fn stream_url(&self) -> String {
        format!(
            "{}/models/{}:streamGenerateContent?alt=sse",
            self.base_url.trim_end_matches('/'),
            self.metadata.model
        )
    }

    /// Extract system instruction from messages.
    fn extract_system_instruction(request: &ChatRequest) -> Option<GeminiContent> {
        request
            .messages
            .iter()
            .find(|m| m.role == hf_core::types::Role::System)
            .map(|m| GeminiContent {
                role: None,
                parts: vec![GeminiPart::Text {
                    extra: serde_json::Map::new(),
                    text: m.content.clone(),
                }],
            })
    }

    /// Build Gemini contents from `ChatRequest` messages (excluding system).
    ///
    /// Consecutive messages with the same role are merged into a single content
    /// entry. This handles multiple `Role::Tool` results from parallel tool
    /// calls, which must be sent as one `user` content with multiple parts.
    fn build_contents(request: &ChatRequest) -> Result<Vec<GeminiContent>, ProviderError> {
        let mut tool_names: std::collections::HashMap<&str, (&str, usize, Option<String>)> =
            std::collections::HashMap::new();
        let mut raw: Vec<(Option<usize>, GeminiContent)> = request
            .messages
            .iter()
            .filter(|m| m.role != hf_core::types::Role::System)
            .map(|m| {
                let role = match m.role {
                    hf_core::types::Role::User | hf_core::types::Role::Tool => "user",
                    hf_core::types::Role::Assistant => "model",
                    hf_core::types::Role::System => unreachable!(),
                };

                // If this is a tool result, wrap it as a function response.
                if m.role == hf_core::types::Role::Tool {
                    if let Some(ref tool_call_id) = m.tool_call_id {
                        let (name, order, provider_id) = tool_names
                            .get(tool_call_id.as_str())
                            .ok_or_else(|| ProviderError::Other {
                                message: "Gemini tool result has no preceding assistant call"
                                    .into(),
                            })?;
                        let response_value = parse_tool_result_response(&m.content);
                        return Ok((
                            Some(*order),
                            GeminiContent {
                                role: Some(role.to_string()),
                                parts: vec![GeminiPart::FunctionResponse {
                                    extra: serde_json::Map::new(),
                                    function_response: GeminiFunctionResponse {
                                        id: provider_id.clone(),
                                        name: String::from(*name),
                                        response: response_value,
                                    },
                                }],
                            },
                        ));
                    }
                }

                if m.role == hf_core::types::Role::Assistant && !m.tool_calls.is_empty() {
                    let parts = gemini_assistant_parts(m)?;
                    for (order, (call, original)) in m
                        .tool_calls
                        .iter()
                        .zip(gemini_part_calls(&parts))
                        .enumerate()
                    {
                        tool_names.insert(
                            call.id.as_str(),
                            (call.name.as_str(), order, original.id.clone()),
                        );
                    }
                    return Ok((
                        None,
                        GeminiContent {
                            role: Some(role.to_string()),
                            parts,
                        },
                    ));
                }

                Ok((
                    None,
                    GeminiContent {
                        role: Some(role.to_string()),
                        parts: vec![GeminiPart::Text {
                            extra: serde_json::Map::new(),
                            text: m.content.clone(),
                        }],
                    },
                ))
            })
            .collect::<Result<_, ProviderError>>()?;

        // Gemini matches repeated function names by position because these
        // wire parts have no call IDs. Tool completion order can differ.
        for results in raw.chunk_by_mut(|left, right| left.0.is_some() && right.0.is_some()) {
            results.sort_by_key(|(order, _)| *order);
        }

        let mut merged: Vec<GeminiContent> = Vec::with_capacity(raw.len());
        for (_, content) in raw {
            if let Some(last) = merged.last_mut() {
                if last.role == content.role {
                    last.parts.extend(content.parts);
                    continue;
                }
            }
            merged.push(content);
        }
        Ok(merged)
    }

    /// Build tool declarations for Gemini format.
    fn build_tools(request: &ChatRequest) -> Option<Vec<GeminiToolDeclaration>> {
        use hf_core::provider::ToolCallingMode;

        // PromptBased mode: never send tool definitions to the provider.
        if request.tool_calling_mode == ToolCallingMode::PromptBased {
            return None;
        }

        if request.tools.is_empty() {
            return None;
        }

        let declarations: Vec<GeminiFunctionDeclaration> = request
            .tools
            .iter()
            .filter_map(|t| {
                let func = t.get("function")?;
                Some(GeminiFunctionDeclaration {
                    name: func.get("name")?.as_str()?.to_string(),
                    description: func
                        .get("description")
                        .and_then(|d| d.as_str())
                        .map(String::from)
                        .unwrap_or_default(),
                    parameters: func.get("parameters").cloned(),
                })
            })
            .collect();

        if declarations.is_empty() {
            None
        } else {
            Some(vec![GeminiToolDeclaration {
                function_declarations: declarations,
            }])
        }
    }

    /// Build the Gemini request body.
    fn build_request_body(request: &ChatRequest) -> Result<GeminiRequest, ProviderError> {
        let system_instruction = Self::extract_system_instruction(request);
        let contents = Self::build_contents(request)?;
        let tools = Self::build_tools(request);

        let generation_config = Some(GeminiGenerationConfig {
            max_output_tokens: request.max_tokens,
            temperature: request.temperature,
            top_p: request.top_p,
            stop_sequences: if request.stop.is_empty() {
                None
            } else {
                Some(request.stop.clone())
            },
        });

        Ok(GeminiRequest {
            contents,
            system_instruction,
            tools,
            generation_config,
        })
    }

    /// Parse a successful Gemini response into `ChatResponse`.
    fn parse_response(
        &self,
        gemini_response: GeminiResponse,
        raw_request: Option<serde_json::Value>,
        raw_response: Option<serde_json::Value>,
    ) -> Result<ChatResponse, ProviderError> {
        let candidate = gemini_response
            .candidates
            .into_iter()
            .next()
            .ok_or_else(|| ProviderError::Other {
                message: "no candidates in Gemini response".into(),
            })?;

        let mut next_image_index = 0;
        let content = join_gemini_text_parts(&candidate.content.parts);
        let tool_calls = collect_gemini_tool_calls(&candidate.content.parts);
        if !tool_calls.is_empty() && candidate.finish_reason.as_deref() != Some("STOP") {
            return Err(incomplete_gemini_calls());
        }
        let generated_images =
            collect_gemini_generated_images(&candidate.content.parts, &mut next_image_index);

        let finish_reason =
            map_gemini_finish_reason(candidate.finish_reason.as_deref(), !tool_calls.is_empty());

        let usage_metadata =
            gemini_response
                .usage_metadata
                .ok_or_else(|| ProviderError::Other {
                    message: "response missing 'usageMetadata': without reported token \
                    counts the caller's budget reservation can never be settled"
                        .into(),
                })?;
        let usage = TokenUsage {
            // Sub-fields may be absent on some Gemini shapes; the usage object
            // itself is required so the budget can be settled.
            input_tokens: usage_metadata.prompt.unwrap_or(0),
            output_tokens: usage_metadata.candidates.unwrap_or(0),
            cache_read_tokens: usage_metadata.cached_content,
            cache_write_tokens: None,
            ..Default::default()
        };

        Ok(ChatResponse {
            id: String::new(), // Gemini doesn't return a response ID in the same way.
            model: self.metadata.model.clone(),
            content,
            reasoning_content: None,
            tool_calls,
            usage,
            finish_reason,
            raw_request,
            raw_response,
            provider_id: None,
            generated_images,
        })
    }
}

#[async_trait]
impl LlmProvider for GeminiProvider {
    #[instrument(skip(self, request), fields(model = %self.metadata.model, provider_id = %self.metadata.id))]
    async fn chat_completion(&self, request: &ChatRequest) -> Result<ChatResponse, ProviderError> {
        if request.request_mode == RequestMode::ImageGeneration {
            return Err(ProviderError::Other {
                message: "dedicated image generation is not implemented for gemini providers"
                    .into(),
            });
        }

        let body = Self::build_request_body(request)?;
        let raw_request = serde_json::to_value(&body).ok();

        let mut request_builder = self.client.post(self.generate_url());
        request_builder =
            crate::http_headers::apply_custom_headers(request_builder, &self.custom_headers)
                .header("Content-Type", "application/json");

        if !self.api_key.is_empty() {
            request_builder = request_builder.header("x-goog-api-key", &self.api_key);
        }

        let response =
            request_builder
                .json(&body)
                .send()
                .await
                .map_err(|e| ProviderError::NetworkError {
                    message: e.to_string(),
                })?;

        let status = response.status();

        if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            let retry_after = response
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse().ok())
                .unwrap_or(60u64);
            // An unreadable or oversized body only loses the quota signal; the 429 and
            // its Retry-After still stand, so it stays a rate limit.
            let error_body = crate::response_body::read_text(response, self.response_body_limits)
                .await
                .unwrap_or_default();
            return Err(
                crate::error_classifier::rate_limit_failure_to_provider_error(
                    &self.metadata.id.to_string(),
                    retry_after,
                    &error_body,
                ),
            );
        }

        if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
            let error_body =
                crate::response_body::read_text(response, self.response_body_limits).await?;
            return Err(crate::error_classifier::auth_failure_to_provider_error(
                &self.metadata.id.to_string(),
                &error_body,
            ));
        }

        if !status.is_success() {
            let error_body =
                crate::response_body::read_text(response, self.response_body_limits).await?;
            return Err(crate::error_classifier::http_failure_to_provider_error(
                &self.metadata.id.to_string(),
                status.as_u16(),
                &error_body,
            ));
        }

        let response_text =
            crate::response_body::read_text(response, self.response_body_limits).await?;
        let raw_response: serde_json::Value =
            serde_json::from_str(&response_text).map_err(|e| ProviderError::Other {
                message: format!("parse response JSON: {e}"),
            })?;

        let gemini_response: GeminiResponse = serde_json::from_value(raw_response.clone())
            .map_err(|e| ProviderError::Other {
                message: format!("parse response: {e}"),
            })?;

        self.parse_response(gemini_response, raw_request, Some(raw_response))
    }

    #[instrument(skip(self, request), fields(model = %self.metadata.model, provider_id = %self.metadata.id))]
    async fn chat_completion_stream(
        &self,
        request: &ChatRequest,
    ) -> Result<ChatStreamResponse, ProviderError> {
        if request.request_mode == RequestMode::ImageGeneration {
            return Err(ProviderError::Other {
                message: "dedicated image generation is not implemented for gemini providers"
                    .into(),
            });
        }

        let body = Self::build_request_body(request)?;
        let raw_request = serde_json::to_value(&body).ok();

        let mut request_builder = self.client.post(self.stream_url());
        request_builder =
            crate::http_headers::apply_custom_headers(request_builder, &self.custom_headers)
                .header("Content-Type", "application/json");

        if !self.api_key.is_empty() {
            request_builder = request_builder.header("x-goog-api-key", &self.api_key);
        }

        let response =
            request_builder
                .json(&body)
                .send()
                .await
                .map_err(|e| ProviderError::NetworkError {
                    message: e.to_string(),
                })?;

        let status = response.status();
        if !status.is_success() {
            // Parse Retry-After from the response headers before consuming the
            // body: `text()` moves the response, so the header must be read first.
            // The non-stream path already honors this header; the streaming path
            // previously hardcoded 60s and ignored it.
            let retry_after = response
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse().ok())
                .unwrap_or(60u64);
            let error_body =
                crate::response_body::read_text(response, self.response_body_limits).await?;
            if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
                return Err(
                    crate::error_classifier::rate_limit_failure_to_provider_error(
                        &self.metadata.id.to_string(),
                        retry_after,
                        &error_body,
                    ),
                );
            }
            if status == reqwest::StatusCode::UNAUTHORIZED
                || status == reqwest::StatusCode::FORBIDDEN
            {
                return Err(crate::error_classifier::auth_failure_to_provider_error(
                    &self.metadata.id.to_string(),
                    &error_body,
                ));
            }
            return Err(crate::error_classifier::http_failure_to_provider_error(
                &self.metadata.id.to_string(),
                status.as_u16(),
                &error_body,
            ));
        }

        let byte_stream = response.bytes_stream();
        let inter_stream = futures::stream::unfold(
            (
                crate::sse::SseStreamState::new(
                    Box::pin(byte_stream),
                    self.response_stream_limits,
                    crate::sse::StreamFraming::Sse,
                ),
                0_usize, // next_image_index
                VecDeque::<InterStreamEvent>::new(),
                Vec::<GeminiPart>::new(),
            ),
            move |mut composite| async move {
                let (ref mut state, ref mut next_image_index, ref mut pending, ref mut parts) =
                    composite;

                if let Some(event) = pending.pop_front() {
                    return Some((Ok(event), composite));
                }

                if state.done {
                    return None;
                }

                loop {
                    if let Some(data) = crate::sse::extract_sse_data(&mut state.buffer) {
                        let trimmed = data.trim();
                        if trimmed.is_empty() {
                            continue;
                        }

                        match serde_json::from_str::<GeminiResponse>(trimmed) {
                            Ok(resp) => {
                                let mut events = match map_gemini_to_inter_events(
                                    &resp,
                                    next_image_index,
                                    parts,
                                ) {
                                    Ok(events) => events,
                                    Err(error) => {
                                        state.terminate();
                                        parts.clear();
                                        return Some((Err(error), composite));
                                    }
                                };
                                if events.is_empty() {
                                    continue;
                                }
                                let first = events.remove(0);
                                pending.extend(events);
                                return Some((Ok(first), composite));
                            }
                            Err(e) => {
                                state.terminate();
                                parts.clear();
                                return Some((
                                    Err(ProviderError::ParseError {
                                        message: format!("Gemini SSE parse error: {e}"),
                                    }),
                                    composite,
                                ));
                            }
                        }
                    }

                    match state.read_next().await {
                        Ok(true) => {}
                        Ok(false) => {
                            if gemini_part_calls(parts).next().is_some() {
                                parts.clear();
                                return Some((Err(incomplete_gemini_calls()), composite));
                            }
                            return None;
                        }
                        Err(e) => {
                            parts.clear();
                            return Some((Err(e), composite));
                        }
                    }
                }
            },
        );

        Ok(ChatStreamResponse {
            stream: crate::inter_stream_adapter::into_chat_stream(Box::pin(inter_stream)),
            raw_request,
            provider_id: None,
            model: String::new(),
            context_window: 0,
        })
    }

    fn metadata(&self) -> &ProviderMetadata {
        &self.metadata
    }
}

// (SSE state and extract_sse_data are now in crate::sse)

fn map_gemini_to_inter_events(
    resp: &GeminiResponse,
    next_image_index: &mut usize,
    retained_parts: &mut Vec<GeminiPart>,
) -> Result<Vec<crate::inter_stream::InterStreamEvent>, ProviderError> {
    use crate::inter_stream::{ImageDelta, InterStreamEvent};

    let candidate = resp.candidates.first();
    let mut events = Vec::new();

    if let Some(candidate) = candidate {
        retained_parts.extend(candidate.content.parts.clone());
        if let Some(reason) = &candidate.finish_reason {
            if reason != "STOP" && gemini_part_calls(retained_parts).next().is_some() {
                return Err(incomplete_gemini_calls());
            }
        }
        if let Some(text) = join_gemini_text_parts(&candidate.content.parts) {
            if !text.is_empty() {
                events.push(InterStreamEvent::TextDelta(text));
            }
        }

        if candidate.finish_reason.is_some() {
            for tc in collect_gemini_tool_calls(retained_parts) {
                events.push(InterStreamEvent::ToolCall(tc));
            }
            retained_parts.clear();
        }

        for part in &candidate.content.parts {
            if let GeminiPart::InlineData { inline_data, .. } = part {
                let idx = *next_image_index;
                *next_image_index += 1;
                events.push(InterStreamEvent::ImageDelta(ImageDelta {
                    index: idx,
                    mime_type: inline_data.mime_type.clone(),
                    partial_data: inline_data.data.clone(),
                    is_complete: true,
                }));
            }
        }
    }

    if let Some(usage) = resp.usage_metadata.as_ref().map(|u| TokenUsage {
        input_tokens: u.prompt.unwrap_or(0),
        output_tokens: u.candidates.unwrap_or(0),
        cache_read_tokens: u.cached_content,
        cache_write_tokens: None,
        ..Default::default()
    }) {
        events.push(InterStreamEvent::Usage(usage));
    }

    if let Some(reason) = candidate.and_then(|c| {
        c.finish_reason
            .as_deref()
            .map(|reason| map_gemini_finish_reason(Some(reason), false))
    }) {
        events.push(InterStreamEvent::Finished(reason));
    }

    Ok(events)
}

fn incomplete_gemini_calls() -> ProviderError {
    ProviderError::ParseError {
        message: "Gemini native calls ended without successful completion".into(),
    }
}

fn join_gemini_text_parts(parts: &[GeminiPart]) -> Option<String> {
    let texts: Vec<&str> = parts
        .iter()
        .filter_map(|part| match part {
            GeminiPart::Text { text, .. } => Some(text.as_str()),
            GeminiPart::FunctionCall { .. }
            | GeminiPart::FunctionResponse { .. }
            | GeminiPart::InlineData { .. } => None,
        })
        .collect();

    if texts.is_empty() {
        None
    } else {
        Some(texts.concat())
    }
}

fn collect_gemini_tool_calls(parts: &[GeminiPart]) -> Vec<ToolCallRequest> {
    let mut calls: Vec<_> = gemini_part_calls(parts)
        .map(|call| function_call_to_tool_call(&call.name, call.args.clone()))
        .collect();
    if !calls.is_empty() {
        let ids: Vec<_> = calls.iter().map(|call| &call.id).collect();
        let metadata = serde_json::json!({
            "gemini": {"version":1, "parts":parts, "tool_call_ids":ids}
        });
        calls[0].provider_metadata = Some(metadata);
    }
    calls
}

fn gemini_part_calls(parts: &[GeminiPart]) -> impl Iterator<Item = &GeminiFunctionCall> {
    parts.iter().filter_map(|part| match part {
        GeminiPart::FunctionCall { function_call, .. } => Some(function_call),
        _ => None,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GeminiContinuation {
    version: u8,
    parts: Vec<GeminiPart>,
    tool_call_ids: Vec<String>,
}

fn invalid_gemini_continuation() -> ProviderError {
    ProviderError::ParseError {
        message: "invalid or mismatched Gemini native continuation state".into(),
    }
}

fn gemini_assistant_parts(
    message: &hf_core::types::Message,
) -> Result<Vec<GeminiPart>, ProviderError> {
    let mut records = message
        .tool_calls
        .iter()
        .enumerate()
        .filter_map(|(index, call)| {
            call.provider_metadata
                .as_ref()
                .and_then(|metadata| metadata.get("gemini"))
                .map(|record| (index, record))
        });
    if let Some((index, record)) = records.next() {
        if index != 0 || records.next().is_some() {
            return Err(invalid_gemini_continuation());
        }
        let continuation: GeminiContinuation =
            serde_json::from_value(record.clone()).map_err(|_| invalid_gemini_continuation())?;
        let originals: Vec<_> = gemini_part_calls(&continuation.parts).collect();
        if continuation.version != 1
            || continuation.tool_call_ids.len() != message.tool_calls.len()
            || originals.len() != message.tool_calls.len()
            || join_gemini_text_parts(&continuation.parts)
                .as_deref()
                .unwrap_or("")
                != message.content
        {
            return Err(invalid_gemini_continuation());
        }
        for ((call, original), id) in message
            .tool_calls
            .iter()
            .zip(originals)
            .zip(&continuation.tool_call_ids)
        {
            if call.id != *id || call.name != original.name || call.arguments != original.args {
                return Err(invalid_gemini_continuation());
            }
        }
        return Ok(continuation.parts);
    }

    let mut parts = Vec::with_capacity(1 + message.tool_calls.len());
    if !message.content.is_empty() {
        parts.push(GeminiPart::Text {
            extra: serde_json::Map::new(),
            text: message.content.clone(),
        });
    }
    parts.extend(
        message
            .tool_calls
            .iter()
            .map(|call| GeminiPart::FunctionCall {
                extra: serde_json::Map::new(),
                function_call: GeminiFunctionCall {
                    id: None,
                    name: call.name.clone(),
                    args: call.arguments.clone(),
                },
            }),
    );
    Ok(parts)
}

fn collect_gemini_generated_images(
    parts: &[GeminiPart],
    next_image_index: &mut usize,
) -> Vec<GeneratedImage> {
    parts
        .iter()
        .filter_map(|part| match part {
            GeminiPart::InlineData { inline_data, .. } => {
                let image = GeneratedImage {
                    index: *next_image_index,
                    mime_type: inline_data.mime_type.clone(),
                    data: inline_data.data.clone(),
                };
                *next_image_index += 1;
                Some(image)
            }
            GeminiPart::Text { .. }
            | GeminiPart::FunctionCall { .. }
            | GeminiPart::FunctionResponse { .. } => None,
        })
        .collect()
}

fn parse_tool_result_response(content: &str) -> serde_json::Value {
    match serde_json::from_str::<serde_json::Value>(content) {
        Ok(value @ serde_json::Value::Object(_)) => value,
        Ok(value) => serde_json::json!({ "result": value }),
        Err(_) => serde_json::json!({ "result": content }),
    }
}

fn function_call_to_tool_call(name: &str, arguments: serde_json::Value) -> ToolCallRequest {
    ToolCallRequest {
        provider_metadata: None,
        id: format!("call_{}", &uuid::Uuid::new_v4().simple().to_string()[..24]),
        name: name.to_string(),
        arguments,
    }
}

fn map_gemini_finish_reason(reason: Option<&str>, has_tool_calls: bool) -> FinishReason {
    match reason {
        Some("STOP") => FinishReason::Stop,
        Some("MAX_TOKENS") => FinishReason::Length,
        Some("SAFETY") => FinishReason::ContentFilter,
        Some("TOOL_USE") => FinishReason::ToolUse,
        Some(_) => FinishReason::Unknown,
        None if has_tool_calls => FinishReason::ToolUse,
        None => FinishReason::Stop,
    }
}

// ---------------------------------------------------------------------------
// Gemini API types (internal)
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct GeminiRequest {
    contents: Vec<GeminiContent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    system_instruction: Option<GeminiContent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tools: Option<Vec<GeminiToolDeclaration>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    generation_config: Option<GeminiGenerationConfig>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct GeminiContent {
    #[serde(skip_serializing_if = "Option::is_none")]
    role: Option<String>,
    parts: Vec<GeminiPart>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(untagged)]
enum GeminiPart {
    Text {
        text: String,
        #[serde(flatten)]
        extra: serde_json::Map<String, serde_json::Value>,
    },
    FunctionCall {
        #[serde(rename = "functionCall")]
        function_call: GeminiFunctionCall,
        #[serde(flatten)]
        extra: serde_json::Map<String, serde_json::Value>,
    },
    FunctionResponse {
        #[serde(rename = "functionResponse")]
        function_response: GeminiFunctionResponse,
        #[serde(flatten)]
        extra: serde_json::Map<String, serde_json::Value>,
    },
    #[serde(rename = "inlineData")]
    InlineData {
        #[serde(rename = "inlineData")]
        inline_data: GeminiInlineData,
        #[serde(flatten)]
        extra: serde_json::Map<String, serde_json::Value>,
    },
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct GeminiInlineData {
    #[serde(rename = "mimeType")]
    mime_type: String,
    data: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct GeminiFunctionCall {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    name: String,
    args: serde_json::Value,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct GeminiFunctionResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    name: String,
    response: serde_json::Value,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct GeminiGenerationConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    max_output_tokens: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    temperature: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    top_p: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stop_sequences: Option<Vec<String>>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct GeminiToolDeclaration {
    function_declarations: Vec<GeminiFunctionDeclaration>,
}

#[derive(Debug, Serialize)]
struct GeminiFunctionDeclaration {
    name: String,
    description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    parameters: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GeminiResponse {
    candidates: Vec<GeminiCandidate>,
    usage_metadata: Option<GeminiUsageMetadata>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GeminiCandidate {
    content: GeminiContent,
    finish_reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GeminiUsageMetadata {
    #[serde(rename = "promptTokenCount")]
    prompt: Option<u32>,
    #[serde(rename = "candidatesTokenCount")]
    candidates: Option<u32>,
    #[serde(rename = "cachedContentTokenCount")]
    cached_content: Option<u32>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sse::extract_sse_data;
    use hf_core::provider::ToolCallingMode;

    #[test]
    fn debug_redacts_api_key() {
        let provider = GeminiProvider::new(
            "gemini-main",
            "gemini-2.0-flash",
            "AIza-super-secret-value".into(),
            None,
            None,
            vec![],
            vec![],
            5,
            1_000_000,
            ToolCallingMode::default(),
        )
        .unwrap();

        let dbg = format!("{provider:?}");
        assert!(
            !dbg.contains("AIza-super-secret-value"),
            "api key leaked: {dbg}"
        );
        assert!(
            dbg.contains("<redacted>"),
            "expected redaction marker: {dbg}"
        );
    }

    #[test]
    fn test_gemini_provider_metadata() {
        let provider = GeminiProvider::new(
            "gemini-main",
            "gemini-2.0-flash",
            "AIza-test".into(),
            None,
            None,
            vec!["fast".into(), "general".into()],
            vec![],
            5,
            1_000_000,
            ToolCallingMode::default(),
        )
        .unwrap();

        let meta = provider.metadata();
        assert_eq!(meta.id, ProviderId::from_string("gemini-main"));
        assert_eq!(meta.model, "gemini-2.0-flash");
        assert_eq!(meta.provider_type, ProviderType::Gemini);
        assert_eq!(meta.tags, vec!["fast", "general"]);
    }

    #[test]
    fn test_gemini_generate_url() {
        let provider = GeminiProvider::new(
            "test",
            "gemini-2.0-flash",
            "test-key".into(),
            None,
            None,
            vec![],
            vec![],
            5,
            1_000_000,
            ToolCallingMode::default(),
        )
        .unwrap();
        assert_eq!(
            provider.generate_url(),
            "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent"
        );
    }

    #[test]
    fn test_gemini_stream_url() {
        let provider = GeminiProvider::new(
            "test",
            "gemini-2.0-flash",
            "test-key".into(),
            None,
            None,
            vec![],
            vec![],
            5,
            1_000_000,
            ToolCallingMode::default(),
        )
        .unwrap();
        assert_eq!(
            provider.stream_url(),
            "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:streamGenerateContent?alt=sse"
        );
    }

    #[test]
    fn test_gemini_custom_base_url() {
        let provider = GeminiProvider::new(
            "test",
            "gemini-2.0-flash",
            "test-key".into(),
            Some("http://localhost:8080/v1beta".into()),
            None,
            vec![],
            vec![],
            5,
            1_000_000,
            ToolCallingMode::default(),
        )
        .unwrap();
        assert_eq!(
            provider.generate_url(),
            "http://localhost:8080/v1beta/models/gemini-2.0-flash:generateContent"
        );
    }

    #[test]
    fn test_gemini_request_serialization() {
        let req = GeminiRequest {
            contents: vec![GeminiContent {
                role: Some("user".into()),
                parts: vec![GeminiPart::Text {
                    extra: serde_json::Map::new(),
                    text: "Hello".into(),
                }],
            }],
            system_instruction: Some(GeminiContent {
                role: None,
                parts: vec![GeminiPart::Text {
                    extra: serde_json::Map::new(),
                    text: "You are a helpful assistant.".into(),
                }],
            }),
            tools: None,
            generation_config: Some(GeminiGenerationConfig {
                max_output_tokens: Some(1024),
                temperature: Some(0.7),
                top_p: None,
                stop_sequences: None,
            }),
        };

        let json = serde_json::to_value(&req).expect("serialize");
        assert_eq!(json["contents"][0]["role"], "user");
        assert_eq!(json["contents"][0]["parts"][0]["text"], "Hello");
        assert_eq!(
            json["systemInstruction"]["parts"][0]["text"],
            "You are a helpful assistant."
        );
        assert_eq!(json["generationConfig"]["maxOutputTokens"], 1024);
    }

    #[test]
    fn test_gemini_response_deserialization() {
        let json = serde_json::json!({
            "candidates": [{
                "content": {
                    "parts": [{"text": "Hello!"}],
                    "role": "model"
                },
                "finishReason": "STOP"
            }],
            "usageMetadata": {
                "promptTokenCount": 10,
                "candidatesTokenCount": 5
            }
        });

        let response: GeminiResponse = serde_json::from_value(json).expect("deserialize");
        assert_eq!(response.candidates.len(), 1);
        assert_eq!(
            response.candidates[0].finish_reason.as_deref(),
            Some("STOP")
        );
        // assert_eq!(
        //     response.usage_metadata.as_ref().unwrap().prompt,
        //     Some(10)
        // );
    }

    #[test]
    fn test_gemini_response_with_tool_call() {
        let json = serde_json::json!({
            "candidates": [{
                "content": {
                    "parts": [{
                        "functionCall": {
                            "name": "get_weather",
                            "args": {"location": "San Francisco"}
                        }
                    }],
                    "role": "model"
                },
                "finishReason": "STOP"
            }],
            "usageMetadata": {
                "promptTokenCount": 20,
                "candidatesTokenCount": 10
            }
        });

        let response: GeminiResponse = serde_json::from_value(json).expect("deserialize");
        let candidate = &response.candidates[0];
        assert_eq!(candidate.content.parts.len(), 1);
        match &candidate.content.parts[0] {
            GeminiPart::FunctionCall { function_call, .. } => {
                assert_eq!(function_call.name, "get_weather");
                assert_eq!(function_call.args["location"], "San Francisco");
            }
            _ => panic!("expected FunctionCall part"),
        }
    }

    #[test]
    fn test_gemini_response_with_inline_image() {
        let json = serde_json::json!({
            "candidates": [{
                "content": {
                    "parts": [{
                        "inlineData": {
                            "mimeType": "image/png",
                            "data": "iVBORw0KGgo="
                        }
                    }],
                    "role": "model"
                },
                "finishReason": "STOP"
            }]
        });

        let response: GeminiResponse = serde_json::from_value(json).expect("deserialize");
        let candidate = &response.candidates[0];
        assert_eq!(candidate.content.parts.len(), 1);
        match &candidate.content.parts[0] {
            GeminiPart::InlineData { inline_data, .. } => {
                assert_eq!(inline_data.mime_type, "image/png");
                assert_eq!(inline_data.data, "iVBORw0KGgo=");
            }
            _ => panic!("expected InlineData part"),
        }
    }

    #[test]
    fn test_gemini_parse_response_collects_generated_images() {
        let provider = GeminiProvider::new(
            "test",
            "gemini-2.0-flash",
            "test-key".into(),
            None,
            None,
            vec![],
            vec![],
            5,
            1_000_000,
            ToolCallingMode::default(),
        )
        .unwrap();
        let response = GeminiResponse {
            candidates: vec![GeminiCandidate {
                content: GeminiContent {
                    role: Some("model".into()),
                    parts: vec![
                        GeminiPart::Text {
                            extra: serde_json::Map::new(),
                            text: "Here is the image.".into(),
                        },
                        GeminiPart::InlineData {
                            extra: serde_json::Map::new(),
                            inline_data: GeminiInlineData {
                                mime_type: "image/png".into(),
                                data: "iVBORw0KGgo=".into(),
                            },
                        },
                    ],
                },
                finish_reason: Some("STOP".into()),
            }],
            usage_metadata: Some(GeminiUsageMetadata {
                prompt: Some(3),
                candidates: Some(2),
                cached_content: None,
            }),
        };

        let parsed = provider
            .parse_response(response, None, None)
            .expect("parse response");
        assert_eq!(parsed.content.as_deref(), Some("Here is the image."));
        assert_eq!(parsed.generated_images.len(), 1);
        assert_eq!(parsed.generated_images[0].index, 0);
        assert_eq!(parsed.generated_images[0].mime_type, "image/png");
        assert_eq!(parsed.generated_images[0].data, "iVBORw0KGgo=");
    }

    #[test]
    fn test_gemini_parse_response_requires_usage_metadata() {
        let provider = GeminiProvider::new(
            "test",
            "gemini-2.0-flash",
            "test-key".into(),
            None,
            None,
            vec![],
            vec![],
            5,
            1_000_000,
            ToolCallingMode::default(),
        )
        .unwrap();
        let response = GeminiResponse {
            candidates: vec![GeminiCandidate {
                content: GeminiContent {
                    role: Some("model".into()),
                    parts: vec![GeminiPart::Text {
                        extra: serde_json::Map::new(),
                        text: "hello".into(),
                    }],
                },
                finish_reason: Some("STOP".into()),
            }],
            usage_metadata: None,
        };

        let error = provider
            .parse_response(response, None, None)
            .expect_err("missing usageMetadata must fail the parse");
        assert!(error.to_string().contains("usageMetadata"), "{error}");
    }

    #[test]
    fn test_gemini_tool_declarations_serialization() {
        let tool = GeminiToolDeclaration {
            function_declarations: vec![GeminiFunctionDeclaration {
                name: "get_weather".into(),
                description: "Get weather for a location".into(),
                parameters: Some(serde_json::json!({
                    "type": "object",
                    "properties": {
                        "location": {"type": "string"}
                    }
                })),
            }],
        };

        let json = serde_json::to_value(&tool).expect("serialize");
        assert_eq!(json["functionDeclarations"][0]["name"], "get_weather");
    }

    #[test]
    fn test_gemini_extract_sse_data() {
        let mut buffer = String::from(
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Hi\"}],\"role\":\"model\"}}]}\n\n",
        );
        let data = extract_sse_data(&mut buffer);
        assert!(data.is_some());
        let data = data.unwrap();
        assert!(data.contains("Hi"));
        assert!(buffer.is_empty());
    }

    #[test]
    fn test_gemini_extract_sse_data_incomplete() {
        let mut buffer = String::from("data: partial data without boundary");
        let data = extract_sse_data(&mut buffer);
        assert!(data.is_none());
        assert!(buffer.contains("partial"));
    }

    #[test]
    fn test_gemini_build_contents() {
        use hf_core::types::{Message, Role};

        let request = ChatRequest {
            messages: vec![
                Message {
                    message_id: String::new(),
                    role: Role::System,
                    content: "Be helpful".into(),
                    tool_call_id: None,
                    tool_calls: vec![],
                    timestamp: hf_core::types::now(),
                    metadata: serde_json::Value::Null,
                },
                Message {
                    message_id: String::new(),
                    role: Role::User,
                    content: "Hello".into(),
                    tool_call_id: None,
                    tool_calls: vec![],
                    timestamp: hf_core::types::now(),
                    metadata: serde_json::Value::Null,
                },
                Message {
                    message_id: String::new(),
                    role: Role::Assistant,
                    content: "Hi there!".into(),
                    tool_call_id: None,
                    tool_calls: vec![],
                    timestamp: hf_core::types::now(),
                    metadata: serde_json::Value::Null,
                },
            ],
            model: None,
            request_mode: RequestMode::TextChat,
            max_tokens: None,
            temperature: None,
            top_p: None,
            tools: vec![],
            tool_calling_mode: ToolCallingMode::default(),
            stop: vec![],
            extra: serde_json::Value::Null,
            thinking: None,
            response_format: None,
            image_generation_options: None,
        };

        // System should be extracted separately.
        let system = GeminiProvider::extract_system_instruction(&request);
        assert!(system.is_some());

        // Contents should not include the system message.
        let contents = GeminiProvider::build_contents(&request).unwrap();
        assert_eq!(contents.len(), 2);
        assert_eq!(contents[0].role.as_deref(), Some("user"));
        assert_eq!(contents[1].role.as_deref(), Some("model"));
    }

    #[test]
    fn gemini_preserves_parallel_assistant_tool_calls_in_request_history() {
        use hf_core::types::Message;

        let mut assistant = Message::assistant("Reading both files");
        assistant.tool_calls = vec![
            ToolCallRequest {
                provider_metadata: None,
                id: "call_first".into(),
                name: "read_file".into(),
                arguments: serde_json::json!({ "path": "a.c" }),
            },
            ToolCallRequest {
                provider_metadata: None,
                id: "call_second".into(),
                name: "read_file".into(),
                arguments: serde_json::json!({ "path": "b.c" }),
            },
        ];
        let request = ChatRequest::from_messages(vec![
            Message::user("Read the files"),
            assistant,
            Message::tool("first file", "call_first"),
            Message::tool("second file", "call_second"),
        ]);

        let contents = GeminiProvider::build_contents(&request).unwrap();
        let json = serde_json::to_value(contents).unwrap();

        assert_eq!(
            json[1],
            serde_json::json!({
                "role": "model",
                "parts": [
                    { "text": "Reading both files" },
                    { "functionCall": { "name": "read_file", "args": { "path": "a.c" } } },
                    { "functionCall": { "name": "read_file", "args": { "path": "b.c" } } }
                ]
            })
        );
        assert_eq!(
            json[2],
            serde_json::json!({
                "role": "user",
                "parts": [
                    { "functionResponse": { "name": "read_file", "response": { "result": "first file" } } },
                    { "functionResponse": { "name": "read_file", "response": { "result": "second file" } } }
                ]
            })
        );
    }

    #[test]
    fn gemini_returns_parallel_tool_results_in_call_order() {
        use hf_core::types::Message;

        let mut assistant = Message::assistant("");
        assistant.tool_calls = vec![
            ToolCallRequest {
                provider_metadata: None,
                id: "call_a".into(),
                name: "read".into(),
                arguments: serde_json::json!({ "path": "a" }),
            },
            ToolCallRequest {
                provider_metadata: None,
                id: "call_b".into(),
                name: "read".into(),
                arguments: serde_json::json!({ "path": "b" }),
            },
        ];
        let request = ChatRequest::from_messages(vec![
            assistant,
            Message::tool("file b", "call_b"),
            Message::tool("file a", "call_a"),
        ]);

        let contents = GeminiProvider::build_contents(&request).unwrap();
        let json = serde_json::to_value(contents).unwrap();

        assert_eq!(
            json[1]["parts"][0]["functionResponse"]["response"]["result"],
            "file a"
        );
        assert_eq!(
            json[1]["parts"][1]["functionResponse"]["response"]["result"],
            "file b"
        );
    }

    #[tokio::test]
    async fn gemini_rejects_orphan_tool_results_before_transport() {
        let provider = GeminiProvider::new(
            "gemini",
            "test-model",
            String::new(),
            Some("invalid-url".into()),
            None,
            Vec::new(),
            Vec::new(),
            1,
            4096,
            ToolCallingMode::Native,
        )
        .unwrap();
        let request = ChatRequest::from_messages(vec![hf_core::types::Message::tool(
            "unmatched result",
            "missing_call",
        )]);

        for error in [
            provider.chat_completion(&request).await.err().unwrap(),
            provider
                .chat_completion_stream(&request)
                .await
                .err()
                .unwrap(),
        ] {
            assert!(
                matches!(error, ProviderError::Other { .. }),
                "unmatched results must fail request construction: {error}"
            );
        }
    }

    #[test]
    fn test_gemini_tool_result_string_is_wrapped_as_response_object() {
        use hf_core::types::Message;

        let mut assistant = Message::assistant("");
        assistant.tool_calls.push(ToolCallRequest {
            provider_metadata: None,
            id: "call_123".into(),
            name: "read_file".into(),
            arguments: serde_json::json!({ "path": "missing.c" }),
        });
        let request = ChatRequest::from_messages(vec![
            assistant,
            Message::tool("\"tool failed\"", "call_123"),
        ]);

        let contents = GeminiProvider::build_contents(&request).unwrap();
        match &contents[1].parts[0] {
            GeminiPart::FunctionResponse {
                function_response, ..
            } => {
                assert_eq!(function_response.name, "read_file");
                assert_eq!(
                    function_response.response,
                    serde_json::json!({ "result": "tool failed" })
                );
            }
            _ => panic!("expected function response"),
        }
    }
}
