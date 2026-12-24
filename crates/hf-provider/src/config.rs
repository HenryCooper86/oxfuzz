//! Provider pool and individual provider configuration.

use std::cell::RefCell;
use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::error::ProviderPoolError;
use crate::router::SelectionStrategy;
use hf_core::provider::{ProviderCapability, ToolCallingMode};

/// HTTP protocol preference for provider-facing requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum HttpProtocol {
    /// Force HTTP/1.1 and send title-case HTTP/1.1 header names.
    #[default]
    Http1,
    /// Force HTTP/2. Header names remain lowercase per HTTP/2 requirements.
    Http2,
}

/// Configuration for the entire provider pool.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderPoolConfig {
    /// Byte budgets applied by every concrete adapter, including health probes.
    #[serde(default)]
    pub response_body_limits: hf_core::provider::ResponseBodyLimitsConfig,

    /// Cumulative and per-frame byte budgets for successful SSE/NDJSON responses.
    #[serde(default)]
    pub response_stream_limits: hf_core::provider::ResponseStreamLimitsConfig,

    /// Individual provider configurations.
    ///
    /// Deserialized leniently: malformed `[[providers]]` blocks are skipped
    /// with a recorded diagnostic rather than failing the whole file.
    #[serde(default, deserialize_with = "deserialize_providers_lenient")]
    pub providers: Vec<ProviderConfig>,

    /// Multi-level proxy configuration (provider > tag > global cascade).
    #[serde(default)]
    pub proxy: ProxyConfig,

    /// Default freeze duration in seconds (before adaptive scaling).
    #[serde(default = "default_freeze_duration_secs")]
    pub default_freeze_duration_secs: u64,

    /// Maximum freeze duration in seconds (cap for exponential backoff).
    #[serde(default = "default_max_freeze_duration_secs")]
    pub max_freeze_duration_secs: u64,

    /// Health check interval in seconds for frozen providers.
    #[serde(default = "default_health_check_interval_secs")]
    pub health_check_interval_secs: u64,

    /// Provider selection strategy.
    #[serde(default)]
    pub selection_strategy: SelectionStrategy,

    /// Global concurrency limit across all providers.
    /// `None` means no global limit (only per-provider limits apply).
    #[serde(default)]
    pub max_global_concurrency: Option<usize>,

    /// Longest time, in seconds, that a request not pinned to a provider may
    /// queue for a free slot when every provider able to serve it is at its
    /// `max_concurrency`. After that it fails with an error saying the
    /// providers were busy.
    ///
    /// It does not limit a pinned request waiting for its provider, or any
    /// request waiting for `max_global_concurrency`.
    ///
    /// The default of 120 lets a request outlast an ordinary completion ahead
    /// of it, while a call that hangs (provider calls have no overall time
    /// limit) still cannot hold up the queue without an error. Raise it for a
    /// slow local server; `0` means do not wait.
    #[serde(default = "default_max_queue_wait_secs")]
    pub max_queue_wait_secs: u64,
}

/// Configuration for a single LLM provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderConfig {
    /// Unique provider ID.
    pub id: String,

    /// Provider backend type.
    pub provider_type: String,

    /// Model name (e.g., "gpt-4o", "claude-3-opus").
    pub model: String,

    /// Whether this provider is enabled. Disabled providers are excluded from
    /// the pool and will not receive any requests.
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Tags for routing (e.g., `["reasoning", "fast", "code"]`).
    #[serde(default = "default_tags", deserialize_with = "deserialize_tags")]
    pub tags: Vec<String>,

    /// Explicit provider capabilities used for request shaping.
    ///
    /// When empty, capabilities are derived from legacy configuration hints
    /// (primarily routing tags) for backward compatibility.
    ///
    /// Deserialized leniently: unknown values are dropped with a recorded
    /// diagnostic rather than failing the parse of the entire file.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_capabilities_lenient"
    )]
    pub capabilities: Vec<ProviderCapability>,

    /// Maximum concurrent requests to this provider.
    #[serde(default = "default_max_concurrency")]
    pub max_concurrency: usize,

    /// Context window size in tokens.
    #[serde(default = "default_context_window")]
    pub context_window: usize,

    /// Context size, in tokens, that an Ollama server is asked to allocate
    /// (`options.num_ctx`), for provider types `ollama` and `ollama-cloud`.
    ///
    /// `None` sends nothing and the server keeps its own default, which is
    /// often far below `context_window`; it then truncates longer prompts
    /// without reporting it. `context_window` is deliberately not sent in its
    /// place: its default of 128000 would make a local server allocate memory
    /// for a context nobody asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub num_ctx: Option<u32>,

    /// Cost per 1000 input tokens.
    #[serde(default)]
    pub cost_per_1k_input: f64,

    /// Cost per 1000 output tokens.
    #[serde(default)]
    pub cost_per_1k_output: f64,

    /// API key (written directly in config).
    /// Takes priority over `api_key_env`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,

    /// Environment variable name containing the API key (fallback).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_env: Option<String>,

    /// API base URL override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,

    /// Additional HTTP headers sent with every provider request.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub headers: HashMap<String, String>,

    /// HTTP protocol used by this provider's client. Defaults to HTTP/1.1.
    #[serde(default)]
    pub http_protocol: HttpProtocol,

    /// For `OpenAI` Response API and OpenAI-compatible providers: send
    /// `stream_options.include_usage = true`
    /// on streaming requests so the final SSE chunk carries token usage.
    ///
    /// Defaults to `false` because several OpenAI-compat backends (older vLLM
    /// builds, some Chinese providers, stricter relays) reject the
    /// `stream_options` field with HTTP 400. Set to `true` only when the
    /// upstream is known to support it (`OpenAI` Response API, Azure `OpenAI`,
    /// recent vLLM, `OpenRouter`, Together, etc.).
    ///
    /// Ignored by providers that do not use the `OpenAI` chat-compatible wire
    /// shape.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_usage: Option<bool>,

    /// For `OpenAI` Response API and OpenAI-compatible providers: send the
    /// output-token limit as `max_completion_tokens` instead of the legacy
    /// `max_tokens` field. Required by newer `OpenAI` reasoning models
    /// (`o1`, `o3`, `gpt-5`, etc.) which reject `max_tokens` with HTTP 400
    /// `unsupported_parameter`.
    ///
    /// Defaults to `false` for backward compatibility with the broader
    /// OpenAI-compatible ecosystem (vLLM, `LiteLLM`, older relays, Ollama)
    /// where only `max_tokens` is recognized. Set to `true` for `OpenAI`
    /// Response API providers serving newer reasoning models.
    ///
    /// Ignored by providers that do not use the `OpenAI` chat-compatible wire
    /// shape.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub use_max_completion_tokens: Option<bool>,

    /// Default sampling temperature for this provider (0.0 - 2.0).
    /// Applied to requests that do not specify a temperature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f64>,

    /// Default nucleus sampling top-p for this provider (0.0 - 1.0).
    /// Applied to requests that do not specify a `top_p`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_p: Option<f64>,

    /// Tool calling mode override for this provider.
    ///
    /// `None` means auto-detect based on `provider_type`:
    /// - `Native` for `openai` (`OpenAI` Response API), `anthropic`, `azure`,
    ///   `gemini`, `deepseek`
    /// - `PromptBased` for `openai-compat`, `custom`, `ollama`, and others
    ///
    /// See [`ProviderConfig::resolve_tool_calling_mode`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_calling_mode: Option<ToolCallingMode>,

    /// Optional icon identifier for GUI display (e.g. "openai", "anthropic").
    /// Matches icon IDs from the @lobehub/icons library.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,

    /// Azure resource name (e.g. "myresource" for `myresource.openai.azure.com`).
    /// When set without `base_url`, the endpoint is constructed as
    /// `https://{resource_name}.openai.azure.com/openai`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub azure_resource_name: Option<String>,

    /// Azure API version override. Defaults to `2024-10-21` for legacy/deployment
    /// modes and `preview` for v1 mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub azure_api_version: Option<String>,

    /// Use deployment-based URL format (`{prefix}/deployments/{model}{path}`)
    /// instead of the v1 format (`{prefix}/v1{path}` with model in body).
    /// Only relevant when `azure_resource_name` or a bare `base_url` prefix is
    /// used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub azure_use_deployment_urls: Option<bool>,

    /// Azure authentication mode. Defaults to `ApiKey`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub azure_auth_mode: Option<AzureAuthMode>,
}

/// Azure authentication mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AzureAuthMode {
    /// Standard `api-key` header authentication.
    ApiKey,
    /// Bearer token authentication (`Authorization: Bearer {token}`).
    /// Used with Azure AD / Entra ID tokens.
    Bearer,
}

/// Multi-level proxy configuration.
///
/// Cascade priority: provider-specific > tag-level > global.
/// Default protocol is SOCKS5 when no scheme is specified in the URL.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyConfig {
    /// Default scheme prepended when proxy URL has no scheme.
    /// Supported: "socks5", "socks5h", "http", "https".
    /// Default: "socks5".
    #[serde(default = "default_proxy_scheme")]
    pub default_scheme: String,

    /// Global proxy (lowest priority fallback).
    pub global: Option<ProxyEntry>,

    /// Per-tag proxy overrides.
    pub tags: HashMap<String, ProxyEntry>,

    /// Per-provider proxy overrides (highest priority).
    pub providers: HashMap<String, ProxyEntry>,
}

/// A single proxy endpoint entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyEntry {
    /// Proxy URL (e.g., `socks5://host:1080`, `http://host:8080`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,

    /// Whether proxy is enabled. Set `false` to bypass proxy for local providers.
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Environment variable name containing proxy credentials in `username:password` format.
    /// If set, the credentials are applied to the proxy URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_env: Option<String>,
}

/// Resolved proxy specification containing the URL and optional authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxySpec {
    /// The normalized proxy URL.
    pub url: String,
    /// Optional proxy credentials `(username, password)`.
    pub auth: Option<(String, String)>,
}

impl ProxySpec {
    /// Return the proxy URL with any resolved `auth_env` credentials embedded as
    /// userinfo (`scheme://user:pass@host:port`), percent-encoding the
    /// credentials via [`reqwest::Url`].
    ///
    /// This is how proxy credentials reach the HTTP client: `reqwest::Proxy`
    /// extracts embedded userinfo and applies it as proxy basic auth (the same
    /// mechanism as [`reqwest::Proxy::basic_auth`]), so credentials flow through
    /// the existing `Option<String>` proxy-URL channel without widening the
    /// provider constructor signatures. When there are no credentials — or the
    /// URL cannot carry userinfo — the bare URL is returned unchanged.
    #[must_use]
    pub fn to_proxy_url(&self) -> String {
        let Some((user, pass)) = self.auth.as_ref() else {
            return self.url.clone();
        };
        match reqwest::Url::parse(&self.url) {
            Ok(mut url) => {
                if url.set_username(user).is_ok() && url.set_password(Some(pass)).is_ok() {
                    url.to_string()
                } else {
                    // Non-hierarchical URL that cannot carry userinfo: keep the
                    // proxy rather than dropping it silently.
                    self.url.clone()
                }
            }
            Err(_) => self.url.clone(),
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_tags() -> Vec<String> {
    vec!["general".to_string()]
}

fn deserialize_tags<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let tags: Vec<String> = serde::Deserialize::deserialize(deserializer)?;
    if tags.is_empty() {
        Ok(default_tags())
    } else {
        Ok(tags)
    }
}

// ---------------------------------------------------------------------------
// Config-load fault tolerance
// ---------------------------------------------------------------------------

thread_local! {
    /// Diagnostics collected while parsing provider configuration on the
    /// current thread. Drained by the loader via [`drain_config_load_errors`]
    /// and surfaced to users (e.g. written to `<state_dir>/last-startup.txt`).
    ///
    /// Thread-local because `serde::Deserialize` has no out-of-band channel
    /// for non-fatal warnings, and the loader runs synchronously on a single
    /// thread, so we don't need cross-thread visibility.
    static CONFIG_LOAD_ERRORS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

/// Record a non-fatal config-load diagnostic. Also emits a `tracing::warn!`
/// so debug builds with a subscriber installed see it immediately.
pub(crate) fn record_config_load_error(msg: impl Into<String>) {
    let s = msg.into();
    tracing::warn!(target: "hf_provider::config", "{}", s);
    CONFIG_LOAD_ERRORS.with(|errs| errs.borrow_mut().push(s));
}

/// Drain and return any diagnostics recorded since the last drain.
///
/// Callers (the service-layer config loader) write these to a user-visible
/// location so release builds without a tracing subscriber still surface
/// "your config parsed but here's what got dropped".
pub fn drain_config_load_errors() -> Vec<String> {
    CONFIG_LOAD_ERRORS.with(|errs| std::mem::take(&mut *errs.borrow_mut()))
}

/// Deserialize `capabilities = [...]` leniently.
///
/// Each entry is parsed independently. Unknown values (typos like `"vison"`,
/// or capability names from a newer y-agent that this binary doesn't know)
/// are dropped with a recorded diagnostic, rather than failing the whole
/// `[[providers]]` block and — because of how TOML parsing aborts on first
/// error — wiping out every provider in the file.
fn deserialize_capabilities_lenient<'de, D>(
    deserializer: D,
) -> Result<Vec<ProviderCapability>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::IntoDeserializer;
    let raw: Vec<String> = Vec::deserialize(deserializer)?;
    let mut out = Vec::with_capacity(raw.len());
    for s in raw {
        let parsed: Result<ProviderCapability, serde::de::value::Error> =
            ProviderCapability::deserialize(s.clone().into_deserializer());
        match parsed {
            Ok(cap) => out.push(cap),
            Err(_) => {
                record_config_load_error(format!(
                    "providers.toml: unknown capability {s:?} \
                     (valid: text, vision, image_generation) -- ignoring this entry"
                ));
            }
        }
    }
    Ok(out)
}

/// Deserialize `[[providers]]` array leniently.
///
/// Each element is parsed independently into [`ProviderConfig`]. If one
/// element fails (missing required field, malformed value), it is dropped
/// with a recorded diagnostic and the remaining providers still load. This
/// prevents one bad config block from emptying the pool.
fn deserialize_providers_lenient<'de, D>(deserializer: D) -> Result<Vec<ProviderConfig>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw: Vec<serde_json::Value> = Vec::deserialize(deserializer)?;
    let mut out = Vec::with_capacity(raw.len());
    for (index, value) in raw.into_iter().enumerate() {
        let id_hint = value
            .get("id")
            .and_then(serde_json::Value::as_str)
            .map_or_else(|| format!("#{index}"), str::to_string);
        match serde_json::from_value::<ProviderConfig>(value) {
            Ok(cfg) => out.push(cfg),
            Err(e) => {
                record_config_load_error(format!(
                    "providers.toml: skipping provider {id_hint:?}: {e}"
                ));
            }
        }
    }
    Ok(out)
}

fn default_proxy_scheme() -> String {
    "socks5".to_string()
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            default_scheme: default_proxy_scheme(),
            global: None,
            tags: HashMap::new(),
            providers: HashMap::new(),
        }
    }
}

fn default_freeze_duration_secs() -> u64 {
    30
}

fn default_max_freeze_duration_secs() -> u64 {
    3600
}

fn default_health_check_interval_secs() -> u64 {
    60
}

fn default_max_queue_wait_secs() -> u64 {
    120
}

fn default_max_concurrency() -> usize {
    5
}

fn default_context_window() -> usize {
    128_000
}

impl Default for ProviderPoolConfig {
    fn default() -> Self {
        Self {
            providers: Vec::new(),
            response_body_limits: hf_core::provider::ResponseBodyLimitsConfig::default(),
            response_stream_limits: hf_core::provider::ResponseStreamLimitsConfig::default(),
            proxy: ProxyConfig::default(),
            default_freeze_duration_secs: default_freeze_duration_secs(),
            max_freeze_duration_secs: default_max_freeze_duration_secs(),
            health_check_interval_secs: default_health_check_interval_secs(),
            selection_strategy: SelectionStrategy::default(),
            max_global_concurrency: None,
            max_queue_wait_secs: default_max_queue_wait_secs(),
        }
    }
}

impl ProviderPoolConfig {
    /// Validate the pool configuration.
    pub fn validate(&self) -> Result<(), ProviderPoolError> {
        self.response_body_limits
            .resolve()
            .map_err(|message| ProviderPoolError::Config { message })?;
        self.response_stream_limits
            .resolve()
            .map_err(|message| ProviderPoolError::Config { message })?;
        if self.max_global_concurrency == Some(0) {
            return Err(ProviderPoolError::Config {
                message: "max_global_concurrency must be at least 1: a zero-permit \
                    semaphore would block every request forever"
                    .into(),
            });
        }
        for entry in self
            .proxy
            .global
            .iter()
            .chain(self.proxy.tags.values())
            .chain(self.proxy.providers.values())
            .filter(|entry| entry.enabled)
        {
            if let Some(url) = &entry.url {
                crate::http_headers::configured_proxy(&self.normalize_proxy_url(url))?;
                if let Some(env_var) = &entry.auth_env {
                    match std::env::var(env_var) {
                        Ok(value) if value.split_once(':').is_some() => {}
                        Ok(_) => {
                            return Err(ProviderPoolError::Config {
                                message: format!(
                                    "proxy auth_env '{env_var}' must be set to a \
                                    'user:pass' value, got a value without ':'"
                                ),
                            });
                        }
                        Err(_) => {
                            return Err(ProviderPoolError::Config {
                                message: format!(
                                    "proxy auth_env '{env_var}' is not set in the \
                                    environment; the proxy would send unauthenticated \
                                    requests"
                                ),
                            });
                        }
                    }
                }
            }
        }
        if self.providers.is_empty() {
            return Err(ProviderPoolError::Config {
                message: "at least one provider must be configured".into(),
            });
        }

        // Check for duplicate IDs.
        let mut seen_ids = std::collections::HashSet::new();
        for p in &self.providers {
            if !seen_ids.insert(&p.id) {
                return Err(ProviderPoolError::DuplicateProvider { id: p.id.clone() });
            }
            if !p.cost_per_1k_input.is_finite()
                || p.cost_per_1k_input < 0.0
                || !p.cost_per_1k_output.is_finite()
                || p.cost_per_1k_output < 0.0
            {
                return Err(ProviderPoolError::Config {
                    message: format!(
                        "provider '{}' costs must be finite, non-negative values",
                        p.id
                    ),
                });
            }
            crate::http_headers::custom_header_map(&p.headers).map_err(|message| {
                ProviderPoolError::Config {
                    message: format!("provider '{}' has invalid custom header: {message}", p.id),
                }
            })?;
            if p.max_concurrency == 0 {
                return Err(ProviderPoolError::Config {
                    message: format!(
                        "provider '{}' max_concurrency must be at least 1: a \
                        zero-permit semaphore would block every request to it forever",
                        p.id
                    ),
                });
            }
            p.validate_num_ctx()?;
            if p.provider_type == "azure" && p.base_url.is_none() && p.azure_resource_name.is_none()
            {
                return Err(ProviderPoolError::Config {
                    message: format!(
                        "azure provider '{}' needs base_url or azure_resource_name; \
                        without one the endpoint is relative and every request \
                        fails as a network error",
                        p.id
                    ),
                });
            }
            if let Some(base_url) = &p.base_url {
                let parsed =
                    reqwest::Url::parse(base_url).map_err(|error| ProviderPoolError::Config {
                        message: format!(
                            "provider '{}' base_url '{base_url}' is not a valid URL: {error}",
                            p.id
                        ),
                    })?;
                if parsed.scheme() != "http" && parsed.scheme() != "https" {
                    return Err(ProviderPoolError::Config {
                        message: format!(
                            "provider '{}' base_url '{base_url}' must use http or https",
                            p.id
                        ),
                    });
                }
            }
        }

        Ok(())
    }

    /// Resolve the effective proxy URL for a given provider.
    ///
    /// Cascade: provider-specific > tag-level (first match) > global.
    /// Returns `None` if proxy is disabled or not configured at any level.
    ///
    /// URLs without a scheme (e.g., `proxy.company.com:1080`) are normalized
    /// by prepending the `default_scheme` (default: `socks5`).
    pub fn resolve_proxy_url(&self, provider_id: &str, tags: &[String]) -> Option<String> {
        // 1. Provider-level override (highest priority).
        if let Some(entry) = self.proxy.providers.get(provider_id) {
            if !entry.enabled {
                return None;
            }
            if let Some(ref url) = entry.url {
                return Some(self.normalize_proxy_url(url));
            }
        }

        // 2. Tag-level override (first matching tag).
        for tag in tags {
            if let Some(entry) = self.proxy.tags.get(tag) {
                if !entry.enabled {
                    return None;
                }
                if let Some(ref url) = entry.url {
                    return Some(self.normalize_proxy_url(url));
                }
            }
        }

        // 3. Global fallback (lowest priority).
        if let Some(ref global) = self.proxy.global {
            if !global.enabled {
                return None;
            }
            if let Some(ref url) = global.url {
                return Some(self.normalize_proxy_url(url));
            }
        }

        None
    }

    /// Normalize a proxy URL by prepending the default scheme if no scheme is present.
    fn normalize_proxy_url(&self, url: &str) -> String {
        if url.contains("://") {
            url.to_string()
        } else {
            format!("{}://{}", self.proxy.default_scheme, url)
        }
    }

    /// Resolve the effective proxy specification (URL + auth) for a given provider.
    ///
    /// Same cascade as `resolve_proxy_url()` but also resolves `auth_env`
    /// credentials from the environment.
    pub fn resolve_proxy_spec(&self, provider_id: &str, tags: &[String]) -> Option<ProxySpec> {
        // Helper to resolve auth from an entry.
        fn resolve_auth(entry: &ProxyEntry) -> Option<(String, String)> {
            entry.auth_env.as_ref().and_then(|env_var| {
                std::env::var(env_var).ok().and_then(|val| {
                    let (user, pass) = val.split_once(':')?;
                    Some((user.to_string(), pass.to_string()))
                })
            })
        }

        // 1. Provider-level override (highest priority).
        if let Some(entry) = self.proxy.providers.get(provider_id) {
            if !entry.enabled {
                return None;
            }
            if let Some(ref url) = entry.url {
                return Some(ProxySpec {
                    url: self.normalize_proxy_url(url),
                    auth: resolve_auth(entry),
                });
            }
        }

        // 2. Tag-level override (first matching tag).
        for tag in tags {
            if let Some(entry) = self.proxy.tags.get(tag) {
                if !entry.enabled {
                    return None;
                }
                if let Some(ref url) = entry.url {
                    return Some(ProxySpec {
                        url: self.normalize_proxy_url(url),
                        auth: resolve_auth(entry),
                    });
                }
            }
        }

        // 3. Global fallback (lowest priority).
        if let Some(ref global) = self.proxy.global {
            if !global.enabled {
                return None;
            }
            if let Some(ref url) = global.url {
                return Some(ProxySpec {
                    url: self.normalize_proxy_url(url),
                    auth: resolve_auth(global),
                });
            }
        }

        None
    }
}

impl ProviderConfig {
    /// Reject a `num_ctx` that the adapter would not send, or that is smaller
    /// than the prompts `context_window` allows.
    fn validate_num_ctx(&self) -> Result<(), ProviderPoolError> {
        let Some(num_ctx) = self.num_ctx else {
            return Ok(());
        };
        let problem = if !matches!(self.provider_type.as_str(), "ollama" | "ollama-cloud") {
            format!(
                "num_ctx applies only to provider types ollama and ollama-cloud; \
                 '{}' would ignore it",
                self.provider_type
            )
        } else if num_ctx == 0 {
            "num_ctx must be at least 1".to_owned()
        } else if usize::try_from(num_ctx).is_ok_and(|held| self.context_window > held) {
            format!(
                "context_window {} is larger than num_ctx {num_ctx}: the prompt budget \
                 exceeds what the server is told to hold, so it would truncate long \
                 prompts; lower context_window or raise num_ctx",
                self.context_window
            )
        } else {
            return Ok(());
        };
        Err(ProviderPoolError::Config {
            message: format!("provider '{}' {problem}", self.id),
        })
    }

    /// Resolve the API key.
    ///
    /// Priority: `api_key` (direct) > `api_key_env` (environment variable).
    pub fn resolve_api_key(&self) -> Option<String> {
        // 1. Direct key in config.
        if let Some(ref key) = self.api_key {
            if !key.is_empty() {
                return Some(key.clone());
            }
        }

        // 2. Environment variable fallback.
        self.api_key_env
            .as_ref()
            .and_then(|env_var| std::env::var(env_var).ok())
            .filter(|key| !key.is_empty())
    }

    /// Resolve the effective tool calling mode for this provider.
    ///
    /// Priority: explicit `tool_calling_mode` override > auto-detect from
    /// `provider_type`.
    ///
    /// First-party providers (`openai` for `OpenAI` Response API, `anthropic`,
    /// `azure`, `gemini`, `deepseek`) default to [`ToolCallingMode::Native`]
    /// because their APIs support structured tool call fields.
    ///
    /// Compatibility/local providers (`openai-compat`, `custom`, `ollama`)
    /// default to [`ToolCallingMode::PromptBased`] because many relay APIs
    /// and local models do not reliably support native tool calling.
    pub fn resolve_tool_calling_mode(&self) -> ToolCallingMode {
        if let Some(mode) = self.tool_calling_mode {
            return mode;
        }
        match self.provider_type.as_str() {
            "openai" | "anthropic" | "azure" | "gemini" | "deepseek" => ToolCallingMode::Native,
            // openai-compat, custom, ollama, and any unknown type.
            _ => ToolCallingMode::PromptBased,
        }
    }

    /// Resolve the effective provider capabilities.
    ///
    /// Priority: explicit `capabilities` > legacy tag-based inference.
    pub fn resolve_capabilities(&self) -> Vec<ProviderCapability> {
        if !self.capabilities.is_empty() {
            return self.capabilities.clone();
        }

        let tag_set = self
            .tags
            .iter()
            .map(|tag| tag.to_ascii_lowercase())
            .collect::<std::collections::HashSet<_>>();

        let has_image_generation =
            tag_set.contains("image") || tag_set.contains("image_generation");
        let has_vision = tag_set.contains("vision");

        let mut capabilities = Vec::new();
        if has_image_generation {
            capabilities.push(ProviderCapability::ImageGeneration);
        }
        if has_vision {
            capabilities.push(ProviderCapability::Text);
            capabilities.push(ProviderCapability::Vision);
        }
        if capabilities.is_empty() {
            capabilities.push(ProviderCapability::Text);
        }

        capabilities
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each fault-tolerance test must drain the thread-local at the top so
    /// diagnostics from previous tests in the same thread don't bleed in.
    fn reset_collector() {
        let _ = drain_config_load_errors();
    }

    #[test]
    fn lenient_capabilities_drop_unknown_keep_valid() {
        reset_collector();
        let toml_str = r#"
            [[providers]]
            id = "x"
            provider_type = "openai-compat"
            model = "m"
            api_key = "k"
            capabilities = ["text", "vison", "image_generation"]
        "#;
        let cfg: ProviderPoolConfig = toml::from_str(toml_str).expect("parse should succeed");
        assert_eq!(
            cfg.providers.len(),
            1,
            "provider should survive bad capability"
        );
        let p = &cfg.providers[0];
        assert_eq!(
            p.capabilities,
            vec![
                ProviderCapability::Text,
                ProviderCapability::ImageGeneration
            ],
            "unknown capability should be silently dropped, valid ones preserved",
        );
        let errors = drain_config_load_errors();
        assert!(
            errors.iter().any(|e| e.contains("vison")),
            "diagnostic should mention the dropped value: got {errors:?}",
        );
    }

    #[test]
    fn lenient_providers_skip_bad_block_keep_good_ones() {
        reset_collector();
        let toml_str = r#"
            [[providers]]
            id = "good1"
            provider_type = "openai-compat"
            model = "m"
            api_key = "k"

            [[providers]]
            # Missing required `id` field — this whole block must be skipped,
            # not abort the file.
            provider_type = "openai-compat"
            model = "m"
            api_key = "k"

            [[providers]]
            id = "good2"
            provider_type = "openai-compat"
            model = "m"
            api_key = "k"
        "#;
        let cfg: ProviderPoolConfig = toml::from_str(toml_str).expect("parse should succeed");
        let ids: Vec<&str> = cfg.providers.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["good1", "good2"],
            "good providers should load despite a malformed sibling block",
        );
        let errors = drain_config_load_errors();
        assert!(
            errors.iter().any(|e| e.contains("skipping provider")),
            "diagnostic should mention the skipped block: got {errors:?}",
        );
    }

    #[test]
    fn lenient_providers_id_hint_uses_index_when_id_missing() {
        reset_collector();
        let toml_str = r#"
            [[providers]]
            provider_type = "openai-compat"
            # no id, no model — invalid
        "#;
        let cfg: ProviderPoolConfig = toml::from_str(toml_str).expect("parse should succeed");
        assert!(cfg.providers.is_empty());
        let errors = drain_config_load_errors();
        assert!(
            errors.iter().any(|e| e.contains("#0")),
            "without an id, diagnostic should fall back to positional hint: got {errors:?}",
        );
    }

    #[test]
    fn lenient_capabilities_all_unknown_yields_empty_vec() {
        reset_collector();
        let toml_str = r#"
            [[providers]]
            id = "x"
            provider_type = "openai-compat"
            model = "m"
            api_key = "k"
            capabilities = ["nonsense", "alsobad"]
        "#;
        let cfg: ProviderPoolConfig = toml::from_str(toml_str).expect("parse should succeed");
        assert_eq!(cfg.providers.len(), 1);
        assert!(
            cfg.providers[0].capabilities.is_empty(),
            "no valid capability ⇒ empty Vec; provider should still load and \
             use legacy tag-based capability inference",
        );
        assert_eq!(drain_config_load_errors().len(), 2);
    }

    /// The new `use_max_completion_tokens` field must deserialize from TOML
    /// (as `Some(true)`) and default to `None` when absent. `None` is treated
    /// as `false` by the providers, preserving legacy `max_tokens` behavior.
    #[test]
    fn use_max_completion_tokens_round_trips_through_toml() {
        let toml_str = r#"
            [[providers]]
            id = "o3-reasoning"
            provider_type = "openai"
            model = "o3"
            api_key = "k"
            use_max_completion_tokens = true

            [[providers]]
            id = "legacy"
            provider_type = "openai"
            model = "gpt-4o"
            api_key = "k"
        "#;
        let cfg: ProviderPoolConfig = toml::from_str(toml_str).expect("parse");
        assert_eq!(cfg.providers[0].use_max_completion_tokens, Some(true));
        assert_eq!(
            cfg.providers[1].use_max_completion_tokens, None,
            "absence keeps the field None so legacy max_tokens path stays the default"
        );
    }

    /// `num_ctx` reaches only the native Ollama API, so an entry that could
    /// not honor it is refused instead of being ignored.
    #[test]
    fn num_ctx_is_validated_against_the_provider_type_and_the_prompt_budget() {
        let check = |provider_type: &str, settings: &str| {
            let raw = format!(
                "[[providers]]\nid = \"local\"\nprovider_type = \"{provider_type}\"\n\
                 model = \"m\"\n{settings}\n"
            );
            toml::from_str::<ProviderPoolConfig>(&raw)
                .expect("parse")
                .validate()
                .map_err(|error| error.to_string())
        };

        for accepted in [
            "context_window = 32768",
            "context_window = 32768\nnum_ctx = 32768",
            "context_window = 8192\nnum_ctx = 32768",
        ] {
            assert_eq!(check("ollama", accepted), Ok(()), "{accepted}");
            assert_eq!(check("ollama-cloud", accepted), Ok(()), "{accepted}");
        }

        let zero = check("ollama", "context_window = 1\nnum_ctx = 0").unwrap_err();
        assert!(zero.contains("num_ctx must be at least 1"), "{zero}");

        let over = check("ollama", "context_window = 32769\nnum_ctx = 32768").unwrap_err();
        assert!(over.contains("'local'"), "{over}");
        assert!(over.contains("prompt budget"), "{over}");
        assert!(over.contains("32769") && over.contains("32768"), "{over}");
        // The default window is larger than a typical local context.
        assert!(check("ollama", "num_ctx = 32768").is_err());

        for other in ["openai", "openai-compat", "anthropic"] {
            let ignored = check(other, "context_window = 1\nnum_ctx = 32768").unwrap_err();
            assert!(ignored.contains("num_ctx"), "{ignored}");
            assert!(ignored.contains(other), "{ignored}");
        }
    }

    #[test]
    fn test_config_deserialize_from_toml() {
        let toml_str = r#"
            default_freeze_duration_secs = 60

            [[providers]]
            id = "openai-gpt4"
            provider_type = "openai"
            model = "gpt-4o"
            tags = ["reasoning", "general"]
            max_concurrency = 10
            context_window = 128000
            api_key_env = "OPENAI_API_KEY"

            [[providers]]
            id = "anthropic-claude"
            provider_type = "anthropic"
            model = "claude-3-opus"
            tags = ["reasoning", "code"]
            api_key_env = "ANTHROPIC_API_KEY"
        "#;
        let config: ProviderPoolConfig = toml::from_str(toml_str).expect("should parse TOML");
        assert_eq!(config.providers.len(), 2);
        assert_eq!(config.providers[0].id, "openai-gpt4");
        assert_eq!(config.providers[0].tags, vec!["reasoning", "general"]);
        assert_eq!(config.providers[1].model, "claude-3-opus");
        assert_eq!(config.default_freeze_duration_secs, 60);
        assert_eq!(config.max_queue_wait_secs, 120, "default");
        let set: ProviderPoolConfig = toml::from_str("max_queue_wait_secs = 900").unwrap();
        assert_eq!(set.max_queue_wait_secs, 900);
    }

    #[test]
    fn test_config_validate_no_providers_fails() {
        let config = ProviderPoolConfig::default();
        assert!(config.validate().is_err());
    }

    #[test]
    fn test_config_validate_duplicate_ids_fails() {
        let config = ProviderPoolConfig {
            providers: vec![
                ProviderConfig {
                    id: "dup".into(),
                    provider_type: "openai".into(),
                    model: "gpt-4".into(),
                    tags: vec![],
                    capabilities: vec![],
                    max_concurrency: 5,
                    context_window: 128_000,
                    num_ctx: None,
                    cost_per_1k_input: 0.0,
                    cost_per_1k_output: 0.0,
                    api_key: None,
                    api_key_env: None,
                    base_url: None,
                    headers: HashMap::new(),
                    http_protocol: HttpProtocol::Http1,
                    include_usage: None,
                    use_max_completion_tokens: None,
                    temperature: None,
                    top_p: None,
                    tool_calling_mode: None,
                    icon: None,
                    azure_resource_name: None,
                    azure_api_version: None,
                    azure_use_deployment_urls: None,
                    azure_auth_mode: None,
                    enabled: true,
                },
                ProviderConfig {
                    id: "dup".into(),
                    provider_type: "anthropic".into(),
                    model: "claude".into(),
                    tags: vec![],
                    capabilities: vec![],
                    max_concurrency: 5,
                    context_window: 200_000,
                    num_ctx: None,
                    cost_per_1k_input: 0.0,
                    cost_per_1k_output: 0.0,
                    api_key: None,
                    api_key_env: None,
                    base_url: None,
                    headers: HashMap::new(),
                    http_protocol: HttpProtocol::Http1,
                    include_usage: None,
                    use_max_completion_tokens: None,
                    temperature: None,
                    top_p: None,
                    tool_calling_mode: None,
                    icon: None,
                    azure_resource_name: None,
                    azure_api_version: None,
                    azure_use_deployment_urls: None,
                    azure_auth_mode: None,
                    enabled: true,
                },
            ],
            ..Default::default()
        };
        let err = config.validate().unwrap_err();
        assert!(err.to_string().contains("dup"));
    }

    #[test]
    fn test_config_validate_rejects_invalid_costs() {
        for invalid in ["-0.1", "nan", "inf"] {
            let raw = format!(
                r#"
                [[providers]]
                id = "priced"
                provider_type = "openai"
                model = "test"
                cost_per_1k_input = {invalid}
                cost_per_1k_output = 0.5
                "#
            );
            let config: ProviderPoolConfig = toml::from_str(&raw).expect("cost should parse");
            assert!(
                config.validate().is_err(),
                "invalid provider cost {invalid} was accepted"
            );
        }
    }

    #[test]
    fn test_config_validate_rejects_zero_global_concurrency() {
        let config = ProviderPoolConfig {
            providers: vec![make_provider_config("openai")],
            max_global_concurrency: Some(0),
            ..ProviderPoolConfig::default()
        };
        let err = config.validate().unwrap_err();
        assert!(
            err.to_string().contains("max_global_concurrency"),
            "zero global concurrency must be rejected: {err}"
        );
    }

    #[test]
    fn test_config_validate_rejects_zero_provider_concurrency() {
        let mut provider = make_provider_config("openai");
        provider.max_concurrency = 0;
        let config = ProviderPoolConfig {
            providers: vec![provider],
            ..ProviderPoolConfig::default()
        };
        let err = config.validate().unwrap_err();
        assert!(
            err.to_string().contains("max_concurrency") && err.to_string().contains("test"),
            "zero per-provider concurrency must be rejected: {err}"
        );
    }

    #[test]
    fn test_config_validate_azure_requires_endpoint() {
        let mut config = ProviderPoolConfig {
            providers: vec![make_provider_config("azure")],
            ..ProviderPoolConfig::default()
        };
        let err = config.validate().unwrap_err();
        assert!(
            err.to_string().contains("azure") && err.to_string().contains("base_url"),
            "azure provider without endpoint must be rejected: {err}"
        );

        // A resource name alone builds the default endpoint.
        let mut provider = make_provider_config("azure");
        provider.azure_resource_name = Some("myresource".into());
        config.providers = vec![provider];
        config
            .validate()
            .expect("azure resource name should satisfy the endpoint requirement");

        // A full base_url also satisfies it.
        let mut provider = make_provider_config("azure");
        provider.base_url = Some("https://myresource.openai.azure.com".into());
        config.providers = vec![provider];
        config
            .validate()
            .expect("azure base_url should satisfy the endpoint requirement");
    }

    #[test]
    fn test_config_validate_rejects_malformed_base_url() {
        for url in [
            "not a url",
            "http://",
            "localhost:11434",
            "ftp://example.com",
        ] {
            let mut provider = make_provider_config("openai-compat");
            provider.base_url = Some(url.into());
            let config = ProviderPoolConfig {
                providers: vec![provider],
                ..ProviderPoolConfig::default()
            };
            assert!(
                config.validate().is_err(),
                "malformed base_url '{url}' was accepted"
            );
        }

        let mut provider = make_provider_config("openai-compat");
        provider.base_url = Some("http://127.0.0.1:8080/v1".into());
        let config = ProviderPoolConfig {
            providers: vec![provider],
            ..ProviderPoolConfig::default()
        };
        config
            .validate()
            .expect("absolute http base_url should pass validation");
    }

    #[test]
    fn test_config_validate_proxy_auth_env_must_resolve() {
        fn config_with_auth_env() -> ProviderPoolConfig {
            let config: ProviderPoolConfig = toml::from_str(
                r#"
                [[providers]]
                id = "test"
                provider_type = "openai"
                model = "gpt-4"

                [proxy.global]
                url = "socks5://proxy.company.com:1080"
                auth_env = "OXFUZZ_TEST_PROXY_CREDS"
                "#,
            )
            .expect("should parse");
            config
        }

        // Unset variable: fail loud at load instead of sending unauthenticated
        // proxy requests that surface as provider outages.
        temp_env::with_var("OXFUZZ_TEST_PROXY_CREDS", Option::<&str>::None, || {
            let err = config_with_auth_env().validate().unwrap_err();
            assert!(
                err.to_string().contains("OXFUZZ_TEST_PROXY_CREDS"),
                "unset proxy auth_env must be rejected: {err}"
            );
        });

        // Value without the `user:pass` shape.
        temp_env::with_var("OXFUZZ_TEST_PROXY_CREDS", Some("nodelimiter"), || {
            let err = config_with_auth_env().validate().unwrap_err();
            assert!(
                err.to_string().contains("user:pass"),
                "malformed proxy auth_env value must be rejected: {err}"
            );
        });

        // Valid value passes.
        temp_env::with_var("OXFUZZ_TEST_PROXY_CREDS", Some("user:pass"), || {
            config_with_auth_env()
                .validate()
                .expect("resolvable auth_env should pass validation");
        });
    }

    #[test]
    fn test_config_default_concurrency() {
        let toml_str = r#"
            [[providers]]
            id = "test"
            provider_type = "openai"
            model = "gpt-4"
        "#;
        let config: ProviderPoolConfig = toml::from_str(toml_str).expect("parse");
        assert_eq!(config.providers[0].max_concurrency, 5);
    }

    #[test]
    fn test_config_api_key_from_env() {
        let config = ProviderConfig {
            id: "test".into(),
            provider_type: "openai".into(),
            model: "gpt-4".into(),
            enabled: true,
            tags: vec![],
            capabilities: vec![],
            max_concurrency: 5,
            context_window: 128_000,
            num_ctx: None,
            cost_per_1k_input: 0.0,
            cost_per_1k_output: 0.0,
            api_key: None,
            api_key_env: Some("Y_AGENT_TEST_KEY_XYZ".into()),
            base_url: None,
            headers: HashMap::new(),
            http_protocol: HttpProtocol::Http1,
            include_usage: None,
            use_max_completion_tokens: None,
            temperature: None,
            top_p: None,
            tool_calling_mode: None,
            icon: None,
            azure_resource_name: None,
            azure_api_version: None,
            azure_use_deployment_urls: None,
            azure_auth_mode: None,
        };

        // Without env var set, should return None.
        assert!(config.resolve_api_key().is_none());

        temp_env::with_var("Y_AGENT_TEST_KEY_XYZ", Some(""), || {
            assert!(config.resolve_api_key().is_none());
        });

        // With env var set.
        temp_env::with_var("Y_AGENT_TEST_KEY_XYZ", Some("sk-test-123"), || {
            assert_eq!(config.resolve_api_key(), Some("sk-test-123".into()));
        });
    }

    #[test]
    fn test_config_direct_api_key() {
        let config = ProviderConfig {
            id: "test".into(),
            provider_type: "openai".into(),
            model: "gpt-4".into(),
            enabled: true,
            tags: vec![],
            capabilities: vec![],
            max_concurrency: 5,
            context_window: 128_000,
            num_ctx: None,
            cost_per_1k_input: 0.0,
            cost_per_1k_output: 0.0,
            api_key: Some("sk-direct-key".into()),
            api_key_env: Some("Y_AGENT_TEST_KEY_DIRECT".into()),
            base_url: None,
            headers: HashMap::new(),
            http_protocol: HttpProtocol::Http1,
            include_usage: None,
            use_max_completion_tokens: None,
            temperature: None,
            top_p: None,
            tool_calling_mode: None,
            icon: None,
            azure_resource_name: None,
            azure_api_version: None,
            azure_use_deployment_urls: None,
            azure_auth_mode: None,
        };

        // Direct key takes priority over env var.
        temp_env::with_var("Y_AGENT_TEST_KEY_DIRECT", Some("sk-env-key"), || {
            assert_eq!(config.resolve_api_key(), Some("sk-direct-key".into()));
        });
    }

    // -----------------------------------------------------------------------
    // Proxy configuration tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_proxy_config_deserialize() {
        let toml_str = r#"
            [[providers]]
            id = "test"
            provider_type = "openai"
            model = "gpt-4"

            [proxy.global]
            url = "socks5://proxy.company.com:1080"

            [proxy.tags.china]
            url = "http://cn-proxy.company.com:8080"

            [proxy.providers.ollama-local]
            enabled = false
        "#;
        let config: ProviderPoolConfig = toml::from_str(toml_str).expect("should parse");

        let global = config.proxy.global.as_ref().expect("global proxy");
        assert_eq!(
            global.url.as_deref(),
            Some("socks5://proxy.company.com:1080")
        );
        assert!(global.enabled);

        let china = config.proxy.tags.get("china").expect("china tag proxy");
        assert_eq!(
            china.url.as_deref(),
            Some("http://cn-proxy.company.com:8080")
        );

        let ollama = config
            .proxy
            .providers
            .get("ollama-local")
            .expect("ollama proxy");
        assert!(!ollama.enabled);
    }

    #[test]
    fn test_proxy_resolve_provider_override() {
        let mut config = ProviderPoolConfig::default();
        config.proxy.global = Some(ProxyEntry {
            url: Some("http://global:8080".into()),
            enabled: true,
            auth_env: None,
        });
        config.proxy.providers.insert(
            "special".into(),
            ProxyEntry {
                url: Some("socks5://special:1080".into()),
                enabled: true,
                auth_env: None,
            },
        );

        // Provider-level should override global.
        let result = config.resolve_proxy_url("special", &["general".into()]);
        assert_eq!(result.as_deref(), Some("socks5://special:1080"));
    }

    #[test]
    fn test_proxy_resolve_tag_override() {
        let mut config = ProviderPoolConfig::default();
        config.proxy.global = Some(ProxyEntry {
            url: Some("http://global:8080".into()),
            enabled: true,
            auth_env: None,
        });
        config.proxy.tags.insert(
            "china".into(),
            ProxyEntry {
                url: Some("http://cn:8080".into()),
                enabled: true,
                auth_env: None,
            },
        );

        // Tag-level should override global for providers with that tag.
        let result = config.resolve_proxy_url("some-provider", &["china".into()]);
        assert_eq!(result.as_deref(), Some("http://cn:8080"));
    }

    #[test]
    fn test_proxy_resolve_global_fallback() {
        let mut config = ProviderPoolConfig::default();
        config.proxy.global = Some(ProxyEntry {
            url: Some("http://global:8080".into()),
            enabled: true,
            auth_env: None,
        });

        let result = config.resolve_proxy_url("any", &["unmatched".into()]);
        assert_eq!(result.as_deref(), Some("http://global:8080"));
    }

    #[test]
    fn test_proxy_resolve_disabled() {
        let mut config = ProviderPoolConfig::default();
        config.proxy.global = Some(ProxyEntry {
            url: Some("http://global:8080".into()),
            enabled: true,
            auth_env: None,
        });
        config.proxy.providers.insert(
            "local".into(),
            ProxyEntry {
                url: None,
                enabled: false,
                auth_env: None,
            },
        );

        // Provider with enabled=false should bypass all proxy levels.
        let result = config.resolve_proxy_url("local", &["general".into()]);
        assert!(result.is_none());
    }

    #[test]
    fn test_proxy_resolve_none() {
        let config = ProviderPoolConfig::default();
        let result = config.resolve_proxy_url("any", &["any".into()]);
        assert!(result.is_none());
    }

    #[test]
    fn test_proxy_default_scheme_is_socks5() {
        let config = ProviderPoolConfig::default();
        assert_eq!(config.proxy.default_scheme, "socks5");
    }

    #[test]
    fn test_proxy_normalize_url_without_scheme() {
        let mut config = ProviderPoolConfig::default();
        config.proxy.global = Some(ProxyEntry {
            url: Some("proxy.company.com:1080".into()),
            enabled: true,
            auth_env: None,
        });

        let result = config.resolve_proxy_url("any", &["any".into()]);
        assert_eq!(result.as_deref(), Some("socks5://proxy.company.com:1080"));
    }

    #[test]
    fn test_proxy_normalize_url_preserves_explicit_scheme() {
        let mut config = ProviderPoolConfig::default();
        config.proxy.global = Some(ProxyEntry {
            url: Some("http://proxy.company.com:8080".into()),
            enabled: true,
            auth_env: None,
        });

        let result = config.resolve_proxy_url("any", &["any".into()]);
        assert_eq!(result.as_deref(), Some("http://proxy.company.com:8080"));
    }

    #[test]
    fn test_proxy_custom_default_scheme() {
        let mut config = ProviderPoolConfig::default();
        config.proxy.default_scheme = "socks5h".into();
        config.proxy.global = Some(ProxyEntry {
            url: Some("proxy.company.com:1080".into()),
            enabled: true,
            auth_env: None,
        });

        let result = config.resolve_proxy_url("any", &["any".into()]);
        assert_eq!(result.as_deref(), Some("socks5h://proxy.company.com:1080"));
    }

    #[test]
    fn test_proxy_normalize_in_provider_override() {
        let mut config = ProviderPoolConfig::default();
        config.proxy.providers.insert(
            "special".into(),
            ProxyEntry {
                url: Some("10.0.0.1:1080".into()),
                enabled: true,
                auth_env: None,
            },
        );

        let result = config.resolve_proxy_url("special", &[]);
        assert_eq!(result.as_deref(), Some("socks5://10.0.0.1:1080"));
    }

    #[test]
    fn test_proxy_normalize_in_tag_override() {
        let mut config = ProviderPoolConfig::default();
        config.proxy.tags.insert(
            "china".into(),
            ProxyEntry {
                url: Some("cn-proxy.local:1080".into()),
                enabled: true,
                auth_env: None,
            },
        );

        let result = config.resolve_proxy_url("any", &["china".into()]);
        assert_eq!(result.as_deref(), Some("socks5://cn-proxy.local:1080"));
    }

    #[test]
    fn test_proxy_config_deserialize_with_default_scheme() {
        let toml_str = r#"
            [[providers]]
            id = "test"
            provider_type = "openai"
            model = "gpt-4"

            [proxy]
            default_scheme = "socks5h"

            [proxy.global]
            url = "proxy.company.com:1080"
        "#;
        let config: ProviderPoolConfig = toml::from_str(toml_str).expect("should parse");
        assert_eq!(config.proxy.default_scheme, "socks5h");

        let result = config.resolve_proxy_url("test", &[]);
        assert_eq!(result.as_deref(), Some("socks5h://proxy.company.com:1080"));
    }

    #[test]
    fn test_proxy_auth_env_resolve() {
        let mut config = ProviderPoolConfig::default();
        config.proxy.global = Some(ProxyEntry {
            url: Some("socks5://proxy.company.com:1080".into()),
            enabled: true,
            auth_env: Some("Y_AGENT_TEST_PROXY_AUTH".into()),
        });

        // Without env var set — spec should have auth = None.
        let spec = config
            .resolve_proxy_spec("any", &["any".into()])
            .expect("should resolve");
        assert_eq!(spec.url, "socks5://proxy.company.com:1080");
        assert!(spec.auth.is_none());

        // With env var set — spec should resolve credentials.
        temp_env::with_var("Y_AGENT_TEST_PROXY_AUTH", Some("user1:secret123"), || {
            let spec = config
                .resolve_proxy_spec("any", &["any".into()])
                .expect("should resolve");
            assert_eq!(spec.url, "socks5://proxy.company.com:1080");
            assert_eq!(spec.auth, Some(("user1".into(), "secret123".into())));
        });
    }

    #[test]
    fn proxy_spec_to_proxy_url_embeds_credentials() {
        // No credentials: the URL is returned unchanged.
        let spec = ProxySpec {
            url: "http://proxy.local:8080".into(),
            auth: None,
        };
        assert_eq!(spec.to_proxy_url(), "http://proxy.local:8080");

        // Credentials are embedded as userinfo and accepted by reqwest, which
        // applies them as proxy basic auth.
        let spec = ProxySpec {
            url: "http://proxy.local:8080".into(),
            auth: Some(("user1".into(), "secret123".into())),
        };
        let url = spec.to_proxy_url();
        assert!(
            url.contains("user1:secret123@"),
            "creds not embedded: {url}"
        );
        assert!(url.contains("proxy.local:8080"), "host lost: {url}");
        assert!(
            reqwest::Proxy::all(&url).is_ok(),
            "reqwest rejected proxy url: {url}"
        );

        // Special characters in credentials are percent-encoded so the URL stays
        // parseable (and reqwest decodes them back when applying basic auth).
        let spec = ProxySpec {
            url: "http://proxy.local:8080".into(),
            auth: Some(("user".into(), "p@ss:word".into())),
        };
        let url = spec.to_proxy_url();
        assert!(!url.contains("p@ss:word"), "password not encoded: {url}");
        assert!(
            reqwest::Proxy::all(&url).is_ok(),
            "reqwest rejected encoded proxy url: {url}"
        );
    }

    #[test]
    fn test_proxy_auth_env_deserialize() {
        let toml_str = r#"
            [[providers]]
            id = "test"
            provider_type = "openai"
            model = "gpt-4"

            [proxy.global]
            url = "socks5://proxy.company.com:1080"
            auth_env = "MY_PROXY_CREDS"
        "#;
        let config: ProviderPoolConfig = toml::from_str(toml_str).expect("should parse");
        let global = config.proxy.global.as_ref().expect("global proxy");
        assert_eq!(global.auth_env.as_deref(), Some("MY_PROXY_CREDS"));
    }

    #[test]
    fn test_provider_config_deserializes_custom_headers() {
        let toml_str = r#"
            [[providers]]
            id = "gateway"
            provider_type = "openai-compat"
            model = "gateway-model"

            [providers.headers]
            "X-LLM-Tenant" = "workspace-a"
            "HTTP-Referer" = "https://y-agent.local"
        "#;

        let config: ProviderPoolConfig = toml::from_str(toml_str).expect("should parse");
        let headers = &config.providers[0].headers;

        assert_eq!(
            headers.get("X-LLM-Tenant").map(String::as_str),
            Some("workspace-a")
        );
        assert_eq!(
            headers.get("HTTP-Referer").map(String::as_str),
            Some("https://y-agent.local")
        );
    }

    #[test]
    fn test_provider_config_rejects_invalid_custom_header() {
        let toml_str = r#"
            [[providers]]
            id = "gateway"
            provider_type = "openai-compat"
            model = "gateway-model"

            [providers.headers]
            "Bad Header" = "value"
        "#;

        let config: ProviderPoolConfig = toml::from_str(toml_str).expect("should parse");
        let err = config
            .validate()
            .expect_err("invalid header should fail validation");

        assert!(err.to_string().contains("invalid custom header"));
        assert!(err.to_string().contains("Bad Header"));
    }

    // -----------------------------------------------------------------------
    // Tool calling mode auto-detection tests
    // -----------------------------------------------------------------------

    fn make_provider_config(provider_type: &str) -> ProviderConfig {
        ProviderConfig {
            id: "test".into(),
            provider_type: provider_type.into(),
            model: "test".into(),
            enabled: true,
            tags: vec![],
            capabilities: vec![],
            max_concurrency: 5,
            context_window: 128_000,
            num_ctx: None,
            cost_per_1k_input: 0.0,
            cost_per_1k_output: 0.0,
            api_key: None,
            api_key_env: None,
            base_url: None,
            headers: HashMap::new(),
            http_protocol: HttpProtocol::Http1,
            include_usage: None,
            use_max_completion_tokens: None,
            temperature: None,
            top_p: None,
            tool_calling_mode: None,
            icon: None,
            azure_resource_name: None,
            azure_api_version: None,
            azure_use_deployment_urls: None,
            azure_auth_mode: None,
        }
    }

    #[test]
    fn test_resolve_tool_calling_mode_native_providers() {
        for pt in ["openai", "anthropic", "azure", "gemini", "deepseek"] {
            let cfg = make_provider_config(pt);
            assert_eq!(
                cfg.resolve_tool_calling_mode(),
                ToolCallingMode::Native,
                "provider_type={pt} should default to Native"
            );
        }
    }

    #[test]
    fn test_resolve_tool_calling_mode_prompt_based_providers() {
        for pt in ["openai-compat", "custom", "ollama", "unknown"] {
            let cfg = make_provider_config(pt);
            assert_eq!(
                cfg.resolve_tool_calling_mode(),
                ToolCallingMode::PromptBased,
                "provider_type={pt} should default to PromptBased"
            );
        }
    }

    #[test]
    fn test_resolve_tool_calling_mode_explicit_override() {
        let mut cfg = make_provider_config("ollama");
        cfg.tool_calling_mode = Some(ToolCallingMode::Native);
        assert_eq!(cfg.resolve_tool_calling_mode(), ToolCallingMode::Native);

        let mut cfg = make_provider_config("openai");
        cfg.tool_calling_mode = Some(ToolCallingMode::PromptBased);
        assert_eq!(
            cfg.resolve_tool_calling_mode(),
            ToolCallingMode::PromptBased
        );
    }

    #[test]
    fn test_resolve_capabilities_defaults_to_text() {
        let cfg = make_provider_config("openai");
        assert_eq!(cfg.resolve_capabilities(), vec![ProviderCapability::Text]);
    }

    #[test]
    fn test_resolve_capabilities_infers_image_generation_from_tags() {
        let mut cfg = make_provider_config("openai-compat");
        cfg.tags = vec!["image".into()];
        assert_eq!(
            cfg.resolve_capabilities(),
            vec![ProviderCapability::ImageGeneration]
        );
    }

    #[test]
    fn test_resolve_capabilities_prefers_explicit_capabilities() {
        let mut cfg = make_provider_config("openai-compat");
        cfg.tags = vec!["image".into()];
        cfg.capabilities = vec![ProviderCapability::Text, ProviderCapability::Vision];
        assert_eq!(
            cfg.resolve_capabilities(),
            vec![ProviderCapability::Text, ProviderCapability::Vision]
        );
    }
}
