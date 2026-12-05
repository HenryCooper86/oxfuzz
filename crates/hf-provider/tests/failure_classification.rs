use std::sync::atomic::Ordering;

use futures::StreamExt;
use hf_core::provider::{ChatRequest, ProviderPool, RouteRequest};
use hf_provider::{ProviderPoolConfig, ProviderPoolImpl};

mod common;
use common::server;

fn pool_for(backend: &str, urls: &[&str]) -> ProviderPoolImpl {
    let providers: Vec<_> = urls
        .iter()
        .enumerate()
        .map(|(i, url)| {
            serde_json::json!({"id": format!("p{i}"), "provider_type": backend,
                "model": "fixture", "api_key": "fixture", "base_url": url,
                "max_concurrency": 1})
        })
        .collect();
    let config: ProviderPoolConfig =
        serde_json::from_value(serde_json::json!({ "providers": providers })).unwrap();
    ProviderPoolImpl::from_config(&config).unwrap()
}

fn request() -> ChatRequest {
    ChatRequest::from_messages(vec![hf_core::types::Message::user("hello")])
}

#[tokio::test]
async fn bad_request_is_not_retried_and_does_not_freeze_any_provider() {
    let first = server(400, vec![br#"{"error":"unsupported field"}"#.to_vec()]).await;
    let second = server(400, vec![br#"{"error":"unsupported field"}"#.to_vec()]).await;
    let pool = pool_for("openai", &[&first.url, &second.url]);
    let error = pool
        .chat_completion(&request(), &RouteRequest::default())
        .await
        .unwrap_err();
    assert!(error.to_string().contains("unsupported field"), "{error}");
    assert_eq!(
        first.calls.load(Ordering::SeqCst) + second.calls.load(Ordering::SeqCst),
        1
    );
    assert!(pool.provider_statuses().await.iter().all(|s| !s.is_frozen));
}

#[tokio::test]
async fn quota_429_freezes_permanently_without_retrying() {
    let body = br#"{"error":{"message":"You exceeded your current quota, please check your plan and billing details.","type":"insufficient_quota"}}"#;
    for backend in ["openai", "azure", "gemini"] {
        let fixture = server(429, vec![body.to_vec()]).await;
        let pool = pool_for(backend, &[&fixture.url]);
        let error = pool
            .chat_completion(&request(), &RouteRequest::default())
            .await
            .unwrap_err();
        assert!(
            matches!(
                error,
                hf_core::provider::ProviderError::QuotaExhausted { .. }
            ),
            "{backend}: {error}"
        );
        assert_eq!(fixture.calls.load(Ordering::SeqCst), 1, "{backend}");
        let status = &pool.provider_statuses().await[0];
        assert!(status.is_frozen, "{backend}");
        assert!(status.thaw_at.is_none(), "{backend}: permanent freeze");
    }
}

#[tokio::test]
async fn gemini_invalid_key_400_freezes_permanently() {
    let fixture = server(
        400,
        vec![br#"{"error":{"code":400,"message":"API key not valid. Please pass a valid API key.","status":"INVALID_ARGUMENT"}}"#.to_vec()],
    )
    .await;
    let pool = pool_for("gemini", &[&fixture.url]);
    let error = pool
        .chat_completion(&request(), &RouteRequest::default())
        .await
        .unwrap_err();
    assert!(
        matches!(error, hf_core::provider::ProviderError::KeyInvalid { .. }),
        "{error}"
    );
    let status = &pool.provider_statuses().await[0];
    assert!(status.is_frozen && status.thaw_at.is_none());
}

fn truncated(backend: &str) -> &'static str {
    match backend {
        "anthropic" => "event: content_block_delta\ndata: {\"delta\":{\"type\":\"text_delta\",\"text\":\"half\"}}\n\n",
        "ollama" => "{\"message\":{\"role\":\"assistant\",\"content\":\"half\"},\"done\":false}\n",
        _ => "data: {\"choices\":[{\"delta\":{\"content\":\"half\"}}]}\n\n",
    }
}

#[tokio::test]
async fn stream_closed_before_the_terminal_event_is_an_error() {
    for backend in ["openai", "azure", "anthropic", "ollama"] {
        let fixture = server(200, vec![truncated(backend).as_bytes().to_vec()]).await;
        let pool = pool_for(backend, &[&fixture.url]);
        let items: Vec<_> = pool
            .chat_completion_stream(&request(), &RouteRequest::default())
            .await
            .unwrap()
            .stream
            .collect()
            .await;
        assert!(
            matches!(
                items.last(),
                Some(Err(hf_core::provider::ProviderError::NetworkError { .. }))
            ),
            "{backend}: {items:?}"
        );
        assert_eq!(
            pool.provider_statuses().await[0].total_errors,
            1,
            "{backend}"
        );
    }
}

#[tokio::test]
async fn azure_finish_reason_without_done_is_complete() {
    let body =
        "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\n";
    let fixture = server(200, vec![body.as_bytes().to_vec()]).await;
    let pool = pool_for("azure", &[&fixture.url]);
    let items: Vec<_> = pool
        .chat_completion_stream(&request(), &RouteRequest::default())
        .await
        .unwrap()
        .stream
        .collect()
        .await;
    assert!(items.iter().all(Result::is_ok), "{items:?}");
}

#[tokio::test]
async fn azure_error_frame_carries_the_configured_provider_id() {
    let body = "data: {\"error\":{\"message\":\"slow down\",\"code\":\"rate_limit_exceeded\"}}\n\n";
    let fixture = server(200, vec![body.as_bytes().to_vec()]).await;
    let pool = pool_for("azure", &[&fixture.url]);
    let items: Vec<_> = pool
        .chat_completion_stream(&request(), &RouteRequest::default())
        .await
        .unwrap()
        .stream
        .collect()
        .await;
    assert!(
        matches!(
            items.last(),
            Some(Err(hf_core::provider::ProviderError::RateLimited { provider, .. })) if provider == "p0"
        ),
        "{items:?}"
    );
}

#[tokio::test]
async fn ollama_reply_without_prompt_eval_count_reports_zero_input_tokens() {
    let body = br#"{"model":"fixture","message":{"role":"assistant","content":"hi"},"done":true,"eval_count":3}"#;
    let fixture = server(200, vec![body.to_vec()]).await;
    let pool = pool_for("ollama", &[&fixture.url]);
    let response = pool
        .chat_completion(&request(), &RouteRequest::default())
        .await
        .unwrap();
    assert_eq!(response.usage.input_tokens, 0);
    assert_eq!(response.usage.output_tokens, 3);
}
