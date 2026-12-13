use std::collections::BTreeMap;

use laravel::errors::Status;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const MAX_BATCH_EVENTS: usize = 1000;

/// An analytics event sent to PostHog `POST /capture/` or `POST /batch/`.
#[derive(Debug, Clone, Serialize)]
pub struct CaptureEvent {
    pub event: String,
    pub distinct_id: String,
    #[serde(default)]
    pub properties: BTreeMap<String, Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
}

impl CaptureEvent {
    pub fn new(event: impl Into<String>, distinct_id: impl Into<String>) -> Self {
        Self {
            event: event.into(),
            distinct_id: distinct_id.into(),
            properties: BTreeMap::new(),
            timestamp: None,
        }
    }

    #[must_use]
    pub fn prop(mut self, key: impl Into<String>, value: impl Into<Value>) -> Self {
        self.properties.insert(key.into(), value.into());
        self
    }

    /// Attaches `$device_id` so server-side funnel events stitch onto anonymous browser sessions.
    #[must_use]
    pub fn device_id(mut self, device_id: impl Into<String>) -> Self {
        let id = device_id.into();
        if !id.trim().is_empty() {
            self.properties.insert("$device_id".into(), json!(id));
        }
        self
    }

    /// Attaches `$set` person properties to this event.
    #[must_use]
    pub fn set_person_props(mut self, props: BTreeMap<String, Value>) -> Self {
        if !props.is_empty() {
            self.properties.insert("$set".into(), json!(props));
        }
        self
    }

    /// Attaches `$set_once` person properties to this event.
    #[must_use]
    pub fn set_once_person_props(mut self, props: BTreeMap<String, Value>) -> Self {
        if !props.is_empty() {
            self.properties.insert("$set_once".into(), json!(props));
        }
        self
    }

    /// Attaches `$groups` (e.g. `company` -> `org_123`) to associate this event with a group.
    #[must_use]
    pub fn group(mut self, group_type: impl Into<String>, group_key: impl Into<String>) -> Self {
        let entry = self
            .properties
            .entry("$groups".into())
            .or_insert_with(|| json!({}));
        if !entry.is_object() {
            *entry = json!({});
        }
        if let Some(map) = entry.as_object_mut() {
            map.insert(group_type.into(), json!(group_key.into()));
        }
        self
    }

    /// Sets an explicit ISO-8601 UTC timestamp for historical backfills.
    #[must_use]
    pub fn timestamp(mut self, iso_timestamp: impl Into<String>) -> Self {
        self.timestamp = Some(iso_timestamp.into());
        self
    }
}

/// Response payload from `POST /decide/?v=3`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FeatureFlagsResponse {
    #[serde(rename = "featureFlags")]
    pub feature_flags: BTreeMap<String, Value>,
    #[serde(default, rename = "featureFlagPayloads")]
    pub feature_flag_payloads: BTreeMap<String, Value>,
    #[serde(default, rename = "errorsWhileComputingFlags")]
    pub errors_while_computing_flags: bool,
}

impl FeatureFlagsResponse {
    /// Returns `true` when `key` evaluates to `true` or a non-empty multivariate variant string.
    #[must_use]
    pub fn is_enabled(&self, key: &str) -> bool {
        match self.feature_flags.get(key) {
            Some(Value::Bool(b)) => *b,
            Some(Value::String(s)) => !s.is_empty(),
            _ => false,
        }
    }

    /// Returns the multivariate string variant if `key` is a string flag.
    #[must_use]
    pub fn variant(&self, key: &str) -> Option<&str> {
        self.feature_flags.get(key).and_then(Value::as_str)
    }

    /// Returns the JSON payload attached to `key`, if present.
    #[must_use]
    pub fn payload(&self, key: &str) -> Option<&Value> {
        self.feature_flag_payloads.get(key)
    }
}

/// Safe public client configuration intended for Inertia shared props / HTML hydration.
///
/// Never exposes `personal_api_key`. Automatically switches `apiHost` to `proxy_path` when
/// `POSTHOG_PROXY_ENABLED=true`, and sets `enabled: false` if consent is required and missing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PostHogClientConfig {
    pub enabled: bool,
    pub api_key: Option<String>,
    pub api_host: Option<String>,
    pub autocapture: bool,
    pub capture_pageview: bool,
    pub capture_pageleave: bool,
    pub capture_exceptions: bool,
    pub session_recording: bool,
    pub person_profiles: String,
    pub respect_consent: bool,
    pub app_name: Option<String>,
}

impl PostHogClientConfig {
    #[must_use]
    pub fn disabled(respect_consent: bool) -> Self {
        Self {
            enabled: false,
            api_key: None,
            api_host: None,
            autocapture: false,
            capture_pageview: false,
            capture_pageleave: false,
            capture_exceptions: false,
            session_recording: false,
            person_profiles: "identified_only".into(),
            respect_consent,
            app_name: None,
        }
    }
}

#[derive(Debug, thiserror::Error, Status)]
#[non_exhaustive]
pub enum PostHogError {
    #[error("Invalid PostHog configuration: {0}")]
    #[status(500)]
    InvalidConfig(String),

    #[error("Invalid PostHog request: {0}")]
    #[status(422)]
    InvalidRequest(String),

    #[error("PostHog API returned HTTP {status_code}: {message}")]
    #[status(502)]
    Api { status_code: u16, message: String },

    #[error("PostHog HTTP request failed: {0}")]
    #[status(502)]
    Http(String),

    #[error("PostHog reported an error while computing feature flag '{0}'")]
    #[status(502)]
    FlagEvaluation(String),
}
