use std::collections::BTreeMap;
use std::fmt;
use std::sync::LazyLock;
use std::time::Duration;

use laravel::cache;
use laravel::http::Request;
use laravel::http::client::{Client, Response};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::form_urlencoded;

use crate::config::PostHogConfig;
use crate::types::{
    CaptureEvent, FeatureFlagsResponse, MAX_BATCH_EVENTS, PostHogClientConfig, PostHogError,
};

static HTTP_CLIENT: LazyLock<Client> = LazyLock::new(Client::for_provider);

const MAX_DEVICE_ID_LEN: usize = 128;

#[derive(Debug, Clone)]
pub(crate) struct CapturedPostHogDeviceId {
    pub(crate) api_key: String,
    pub(crate) device_id: String,
}

/// Host-agnostic PostHog client for server-side capture, batching, identity, exceptions, and
/// cached feature flag evaluation.
///
/// Uses `laravel::http::client::Client::for_provider()` so `laravel::http::client::fake()` works
/// cleanly in tests.
#[derive(Clone)]
pub struct PostHogClient {
    config: PostHogConfig,
}

impl fmt::Debug for PostHogClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PostHogClient")
            .field("config", &self.config)
            .finish()
    }
}

impl PostHogClient {
    #[must_use]
    pub fn new(config: PostHogConfig) -> Self {
        Self { config }
    }

    #[must_use]
    pub fn config(&self) -> &PostHogConfig {
        &self.config
    }

    /// Returns `true` when PostHog is enabled and has a valid project API key + host.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.config.enabled
            && self.config.validated_api_key().is_ok()
            && self.config.validated_host().is_ok()
    }

    /// Builds sanitized public configuration for Inertia / frontend hydration.
    ///
    /// Pass `analytics_consented`:
    /// - When `POSTHOG_RESPECT_CONSENT=true`, returns a disabled config unless
    ///   `analytics_consented == Some(true)`.
    /// - When `POSTHOG_PROXY_ENABLED=true`, points `apiHost` to `POSTHOG_PROXY_PATH` so browser
    ///   traffic routes through your first-party domain.
    #[must_use]
    pub fn client_config(&self, analytics_consented: Option<bool>) -> PostHogClientConfig {
        if !self.is_active() {
            return PostHogClientConfig::disabled(self.config.respect_consent);
        }
        if self.config.respect_consent && analytics_consented != Some(true) {
            return PostHogClientConfig::disabled(true);
        }

        let Ok(api_key) = self.config.validated_api_key() else {
            return PostHogClientConfig::disabled(self.config.respect_consent);
        };
        let api_host = if self.config.proxy_enabled {
            Some(self.config.effective_proxy_path())
        } else {
            self.config.validated_host().ok()
        };

        let Some(api_host) = api_host else {
            return PostHogClientConfig::disabled(self.config.respect_consent);
        };

        PostHogClientConfig {
            enabled: true,
            api_key: Some(api_key.to_owned()),
            api_host: Some(api_host),
            autocapture: self.config.autocapture,
            capture_pageview: self.config.capture_pageview,
            capture_pageleave: self.config.capture_pageleave,
            capture_exceptions: self.config.capture_exceptions,
            session_recording: self.config.session_recording,
            person_profiles: self.config.normalized_person_profiles().to_owned(),
            respect_consent: self.config.respect_consent,
            app_name: self.config.normalized_app_name().map(ToOwned::to_owned),
        }
    }

    /// Extracts PostHog's browser `$device_id` from either the `x-posthog-device-id` header or
    /// the standard `ph_<api_key>_posthog` browser cookie so server-side funnel events stitch onto
    /// anonymous client journeys.
    #[must_use]
    pub fn extract_device_id(&self, request: &Request) -> Option<String> {
        if let Some(raw) = request.header("x-posthog-device-id")
            && let Some(valid) = sanitize_device_id(raw)
        {
            return Some(valid);
        }

        let key = self.config.validated_api_key().ok()?;
        let cookie_name = self.config.device_id_cookie_name()?;
        if let Some(raw_cookie) = request.cookie(&cookie_name)
            && let Some(valid) = parse_device_id_from_cookie(&raw_cookie)
        {
            return Some(valid);
        }

        request
            .extension::<CapturedPostHogDeviceId>()
            .filter(|captured| captured.api_key == key)
            .map(|captured| captured.device_id.clone())
    }

    /// Captures a single server-side event (`POST /capture/`). No-ops cleanly when disabled.
    pub async fn capture(&self, event: &CaptureEvent) -> Result<(), PostHogError> {
        if !self.config.enabled {
            return Ok(());
        }
        validate_event(event)?;
        let (host, api_key) = self.ready()?;
        let properties = self.enrich_properties(&event.properties);

        let mut payload = json!({
            "api_key": api_key,
            "event": event.event,
            "distinct_id": event.distinct_id.trim(),
            "properties": properties,
        });
        if let Some(ts) = &event.timestamp {
            payload["timestamp"] = json!(ts);
        }

        let response = HTTP_CLIENT
            .post(format!("{host}/capture/"))
            .timeout(self.config.timeout())
            .json(payload)
            .send()
            .await
            .map_err(|err| PostHogError::Http(err.to_string()))?;

        check_ok(response)
    }

    /// Captures a batch of up to 1,000 events in one HTTP request (`POST /batch/`).
    pub async fn capture_batch(&self, events: &[CaptureEvent]) -> Result<(), PostHogError> {
        if !self.config.enabled || events.is_empty() {
            return Ok(());
        }
        if events.len() > MAX_BATCH_EVENTS {
            return Err(PostHogError::InvalidRequest(format!(
                "PostHog batch cannot exceed {MAX_BATCH_EVENTS} events."
            )));
        }
        for event in events {
            validate_event(event)?;
        }

        let (host, api_key) = self.ready()?;
        let batch: Vec<Value> = events
            .iter()
            .map(|e| {
                let mut item = json!({
                    "event": e.event,
                    "distinct_id": e.distinct_id.trim(),
                    "properties": self.enrich_properties(&e.properties),
                });
                if let Some(ts) = &e.timestamp {
                    item["timestamp"] = json!(ts);
                }
                item
            })
            .collect();

        let response = HTTP_CLIENT
            .post(format!("{host}/batch/"))
            .timeout(self.config.timeout())
            .json(json!({
                "api_key": api_key,
                "batch": batch,
            }))
            .send()
            .await
            .map_err(|err| PostHogError::Http(err.to_string()))?;

        check_ok(response)
    }

    /// Identifies a user and merges an optional anonymous `$anon_distinct_id` (`$identify`).
    pub async fn identify(
        &self,
        distinct_id: &str,
        anon_distinct_id: Option<&str>,
        set_props: BTreeMap<String, Value>,
        set_once_props: BTreeMap<String, Value>,
    ) -> Result<(), PostHogError> {
        let mut event = CaptureEvent::new("$identify", distinct_id)
            .set_person_props(set_props)
            .set_once_person_props(set_once_props);
        if let Some(anon) = anon_distinct_id.map(str::trim).filter(|s| !s.is_empty()) {
            event = event.prop("$anon_distinct_id", anon);
        }
        self.capture(&event).await
    }

    /// Creates an alias linking `alias` to `distinct_id` (`$create_alias`).
    pub async fn alias(&self, distinct_id: &str, alias: &str) -> Result<(), PostHogError> {
        if !self.config.enabled {
            return Ok(());
        }
        if alias.trim().is_empty() {
            return Err(PostHogError::InvalidRequest(
                "`alias` must not be empty.".into(),
            ));
        }
        let event = CaptureEvent::new("$create_alias", distinct_id).prop("alias", alias.trim());
        self.capture(&event).await
    }

    /// Identifies a PostHog group (e.g. `"organization"`, `"org_42"`) with `$group_set` properties.
    pub async fn group_identify(
        &self,
        group_type: &str,
        group_key: &str,
        properties: BTreeMap<String, Value>,
    ) -> Result<(), PostHogError> {
        if !self.config.enabled {
            return Ok(());
        }
        if group_type.trim().is_empty() || group_key.trim().is_empty() {
            return Err(PostHogError::InvalidRequest(
                "`group_type` and `group_key` must not be empty.".into(),
            ));
        }
        let distinct_id = format!("${}_{}", group_type.trim(), group_key.trim());
        let event = CaptureEvent::new("$groupidentify", distinct_id)
            .prop("$group_type", group_type.trim())
            .prop("$group_key", group_key.trim())
            .prop("$group_set", json!(properties));
        self.capture(&event).await
    }

    /// Captures a server-side exception (`$exception`) when `POSTHOG_CAPTURE_EXCEPTIONS=true`.
    pub async fn capture_exception(
        &self,
        distinct_id: &str,
        exception_type: &str,
        message: &str,
        extra: BTreeMap<String, Value>,
    ) -> Result<(), PostHogError> {
        if !self.config.enabled || !self.config.capture_exceptions {
            return Ok(());
        }
        let mut event = CaptureEvent::new("$exception", distinct_id)
            .prop("$exception_type", exception_type)
            .prop("$exception_message", message)
            .prop(
                "$exception_list",
                json!([{
                    "type": exception_type,
                    "value": message,
                    "mechanism": { "handled": true, "type": "generic" }
                }]),
            );
        for (k, v) in extra {
            event.properties.entry(k).or_insert(v);
        }
        self.capture(&event).await
    }

    /// Evaluates PostHog feature flags for `distinct_id` (`POST /decide/?v=3`), caching results
    /// in Laravel's configured cache store for `POSTHOG_FLAG_CACHE_TTL_SECS`.
    pub async fn evaluate_flags(
        &self,
        distinct_id: &str,
        groups: BTreeMap<String, String>,
        person_properties: BTreeMap<String, Value>,
    ) -> Result<FeatureFlagsResponse, PostHogError> {
        if !self.config.enabled {
            return Ok(FeatureFlagsResponse::default());
        }
        if distinct_id.trim().is_empty() {
            return Err(PostHogError::InvalidRequest(
                "`distinct_id` must not be empty.".into(),
            ));
        }
        let (host, api_key) = self.ready()?;
        let ttl = self.config.effective_flag_cache_ttl_secs();
        let cache_key = flags_cache_key(&host, api_key, distinct_id, &groups, &person_properties);

        if ttl > 0 {
            match cache::get::<FeatureFlagsResponse>(&cache_key).await {
                Ok(Some(cached)) => return Ok(cached),
                Ok(None) => {}
                Err(err) => {
                    tracing::warn!(error = %err, "PostHog feature flag cache read failed");
                }
            }
        }

        let mut body = json!({
            "api_key": api_key,
            "distinct_id": distinct_id.trim(),
        });
        if !groups.is_empty() {
            body["groups"] = json!(groups);
        }
        if !person_properties.is_empty() {
            body["person_properties"] = json!(person_properties);
        }

        let response = HTTP_CLIENT
            .post(format!("{host}/decide/?v=3"))
            .timeout(self.config.timeout())
            .json(body)
            .send()
            .await
            .map_err(|err| PostHogError::Http(err.to_string()))?;

        let status = response.status().as_u16();
        let text = response.text();
        if !(200..300).contains(&status) {
            return Err(PostHogError::Api {
                status_code: status,
                message: truncate_body(&text),
            });
        }
        let parsed: FeatureFlagsResponse =
            serde_json::from_str(&text).map_err(|err| PostHogError::Api {
                status_code: status,
                message: format!("Invalid PostHog /decide response: {err}"),
            })?;

        if ttl > 0
            && !parsed.errors_while_computing_flags
            && let Err(err) = cache::put(&cache_key, &parsed, Duration::from_secs(ttl)).await
        {
            tracing::warn!(error = %err, "PostHog feature flag cache write failed");
        }
        Ok(parsed)
    }

    /// Convenience helper returning `true` if `flag_key` is enabled for `distinct_id`.
    pub async fn is_feature_enabled(
        &self,
        flag_key: &str,
        distinct_id: &str,
    ) -> Result<bool, PostHogError> {
        let flags = self
            .evaluate_flags(distinct_id, BTreeMap::new(), BTreeMap::new())
            .await?;
        if flags.errors_while_computing_flags && !flags.feature_flags.contains_key(flag_key) {
            return Err(PostHogError::FlagEvaluation(flag_key.to_owned()));
        }
        Ok(flags.is_enabled(flag_key))
    }

    fn enrich_properties(&self, input: &BTreeMap<String, Value>) -> BTreeMap<String, Value> {
        let mut props = input.clone();
        props
            .entry("$lib".into())
            .or_insert_with(|| json!("laravel-rust-posthog"));
        props
            .entry("$lib_version".into())
            .or_insert_with(|| json!(env!("CARGO_PKG_VERSION")));
        if let Some(app_name) = self.config.normalized_app_name() {
            props.entry("app".into()).or_insert_with(|| json!(app_name));
        }
        props
    }

    fn ready(&self) -> Result<(String, &str), PostHogError> {
        let key = self
            .config
            .validated_api_key()
            .map_err(PostHogError::InvalidConfig)?;
        let host = self
            .config
            .validated_host()
            .map_err(PostHogError::InvalidConfig)?;
        Ok((host, key))
    }
}

fn validate_event(event: &CaptureEvent) -> Result<(), PostHogError> {
    if event.event.trim().is_empty() {
        return Err(PostHogError::InvalidRequest(
            "`event` name must not be empty.".into(),
        ));
    }
    if event.distinct_id.trim().is_empty() {
        return Err(PostHogError::InvalidRequest(
            "`distinct_id` must not be empty.".into(),
        ));
    }
    Ok(())
}

fn check_ok(response: Response) -> Result<(), PostHogError> {
    let status = response.status().as_u16();
    if (200..300).contains(&status) {
        return Ok(());
    }
    Err(PostHogError::Api {
        status_code: status,
        message: truncate_body(&response.text()),
    })
}

fn flags_cache_key(
    host: &str,
    api_key: &str,
    distinct_id: &str,
    groups: &BTreeMap<String, String>,
    person_properties: &BTreeMap<String, Value>,
) -> String {
    let mut hasher = Sha256::new();
    let canonical = serde_json::to_vec(&(host, api_key, distinct_id.trim(), groups, person_properties))
        .unwrap_or_default();
    hasher.update(&canonical);
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(32);
    for b in &digest[..16] {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    format!("posthog:flags:{hex}")
}

/// Extracts and validates `$device_id` from a URL-encoded or raw JSON PostHog cookie value.
pub fn parse_device_id_from_cookie(raw_cookie: &str) -> Option<String> {
    let decoded: String = form_urlencoded::parse(format!("v={raw_cookie}").as_bytes())
        .find(|(k, _)| k == "v")
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| raw_cookie.to_owned());

    let parsed: Value = serde_json::from_str(&decoded)
        .or_else(|_| serde_json::from_str(raw_cookie))
        .ok()?;
    let raw_id = parsed.get("$device_id").and_then(Value::as_str)?;
    sanitize_device_id(raw_id)
}

fn sanitize_device_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_DEVICE_ID_LEN
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return None;
    }
    Some(trimmed.to_owned())
}

fn truncate_body(body: &str) -> String {
    const LIMIT: usize = 240;
    let trimmed = body.trim();
    if trimmed.chars().count() <= LIMIT {
        trimmed.to_owned()
    } else {
        let mut out: String = trimmed.chars().take(LIMIT).collect();
        out.push('…');
        out
    }
}
