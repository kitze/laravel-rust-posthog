use std::fmt;
use std::time::Duration;

use laravel::config::Section;
use url::{Host, Url};

pub const DEFAULT_POSTHOG_HOST: &str = "https://us.i.posthog.com";
pub const DEFAULT_POSTHOG_PROXY_PATH: &str = "/ingest";
pub const DEFAULT_POSTHOG_TIMEOUT_SECS: u64 = 10;
pub const MIN_POSTHOG_TIMEOUT_SECS: u64 = 1;
pub const MAX_POSTHOG_TIMEOUT_SECS: u64 = 60;
pub const MAX_FLAG_CACHE_TTL_SECS: u64 = 86_400;

/// Configuration for `laravel-rust-posthog`, discovered automatically by
/// [`crate::PostHogServiceProvider`].
///
/// Works identically with PostHog US Cloud (`https://us.i.posthog.com`), EU Cloud
/// (`https://eu.i.posthog.com`), or self-hosted instances (e.g. `https://posthog.server.kitze.io`).
#[derive(Clone, Section)]
#[non_exhaustive]
pub struct PostHogConfig {
    /// Master kill switch (`false` by default so unconfigured/dev apps send zero telemetry).
    #[env("POSTHOG_ENABLED", default = false)]
    pub enabled: bool,

    /// PostHog project API key (`phc_...`).
    #[env("POSTHOG_API_KEY", "POSTHOG_KEY", default = "")]
    pub api_key: String,

    /// Optional PostHog personal API key (`phx_...`) for private/admin endpoints; always redacted.
    #[env("POSTHOG_PERSONAL_API_KEY")]
    pub personal_api_key: Option<String>,

    /// PostHog ingest origin (`https://us.i.posthog.com`, `https://eu.i.posthog.com`, or self-hosted).
    #[env("POSTHOG_HOST", default = "https://us.i.posthog.com")]
    pub host: String,

    /// Allow `http://` ONLY for loopback hosts (`localhost`, `127.0.0.1`, `::1`) in local dev/tests.
    #[env("POSTHOG_ALLOW_INSECURE_HOST", default = false)]
    pub allow_insecure_host: bool,

    /// Outbound HTTP timeout in seconds (`1..=60`, default `10`).
    #[env("POSTHOG_TIMEOUT_SECS", default = 10)]
    pub timeout_secs: u64,

    /// Optional app identifier auto-attached as `app` on captured events (e.g. `"flavors.design"`).
    #[env("POSTHOG_APP_NAME", default = "")]
    pub app_name: String,

    /// Enable the opt-in first-party reverse proxy at `POSTHOG_PROXY_PATH` (default `false`).
    #[env("POSTHOG_PROXY_ENABLED", default = false)]
    pub proxy_enabled: bool,

    /// Mounted prefix for the optional first-party reverse proxy (default `"/ingest"`).
    #[env("POSTHOG_PROXY_PATH", default = "/ingest")]
    pub proxy_path: String,

    /// Trust proxy-forwarded IP headers (`CF-Connecting-IP`, `True-Client-IP`,
    /// `X-Forwarded-For`, `X-Real-IP`) in the reverse proxy (`false` by default).
    ///
    /// When `false`, the proxy relies solely on Laravel's framework-resolved `request.ip()`
    /// so untrusted clients cannot spoof GeoIP headers.
    #[env(
        "POSTHOG_PROXY_TRUST_FORWARDED_HEADERS",
        "POSTHOG_TRUST_PROXY_HEADERS",
        default = false
    )]
    pub proxy_trust_forwarded_headers: bool,

    /// Client feature toggle: PostHog autocapture (default `true`).
    #[env("POSTHOG_AUTOCAPTURE", default = true)]
    pub autocapture: bool,

    /// Client feature toggle: automatic pageview capture (`false` by default for Inertia SPAs).
    #[env("POSTHOG_CAPTURE_PAGEVIEW", default = false)]
    pub capture_pageview: bool,

    /// Client feature toggle: pageleave capture (default `true`).
    #[env("POSTHOG_CAPTURE_PAGELEAVE", default = true)]
    pub capture_pageleave: bool,

    /// Client + server feature toggle: exception capture (default `true`).
    #[env("POSTHOG_CAPTURE_EXCEPTIONS", default = true)]
    pub capture_exceptions: bool,

    /// Client feature toggle: session recording (`false` by default for privacy).
    #[env("POSTHOG_SESSION_RECORDING", default = false)]
    pub session_recording: bool,

    /// Person profiles mode: `"identified_only"` (default) or `"always"`.
    #[env("POSTHOG_PERSON_PROFILES", default = "identified_only")]
    pub person_profiles: String,

    /// When `true`, client config & server helpers require explicit analytics consent.
    #[env("POSTHOG_RESPECT_CONSENT", default = false)]
    pub respect_consent: bool,

    /// Cache TTL in seconds for `/decide/?v=3` feature flag evaluations (`0` disables cache).
    #[env("POSTHOG_FLAG_CACHE_TTL_SECS", default = 60)]
    pub flag_cache_ttl_secs: u64,
}

impl fmt::Debug for PostHogConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PostHogConfig")
            .field("enabled", &self.enabled)
            .field(
                "api_key",
                &if self.api_key.trim().is_empty() {
                    ""
                } else {
                    "[REDACTED]"
                },
            )
            .field(
                "personal_api_key",
                &self.personal_api_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("host", &sanitize_url_for_debug(&self.host))
            .field("allow_insecure_host", &self.allow_insecure_host)
            .field("timeout_secs", &self.timeout_secs)
            .field("app_name", &self.app_name)
            .field("proxy_enabled", &self.proxy_enabled)
            .field("proxy_path", &self.proxy_path)
            .field(
                "proxy_trust_forwarded_headers",
                &self.proxy_trust_forwarded_headers,
            )
            .field("autocapture", &self.autocapture)
            .field("capture_pageview", &self.capture_pageview)
            .field("capture_pageleave", &self.capture_pageleave)
            .field("capture_exceptions", &self.capture_exceptions)
            .field("session_recording", &self.session_recording)
            .field("person_profiles", &self.person_profiles)
            .field("respect_consent", &self.respect_consent)
            .field("flag_cache_ttl_secs", &self.flag_cache_ttl_secs)
            .finish()
    }
}

impl PostHogConfig {
    /// Creates an enabled programmatic config for tests or manual construction.
    #[must_use]
    pub fn new(api_key: impl Into<String>, host: impl Into<String>) -> Self {
        Self {
            enabled: true,
            api_key: api_key.into(),
            personal_api_key: None,
            host: host.into(),
            allow_insecure_host: false,
            timeout_secs: DEFAULT_POSTHOG_TIMEOUT_SECS,
            app_name: String::new(),
            proxy_enabled: false,
            proxy_path: DEFAULT_POSTHOG_PROXY_PATH.to_owned(),
            proxy_trust_forwarded_headers: false,
            autocapture: true,
            capture_pageview: false,
            capture_pageleave: true,
            capture_exceptions: true,
            session_recording: false,
            person_profiles: "identified_only".to_owned(),
            respect_consent: false,
            flag_cache_ttl_secs: 60,
        }
    }

    pub fn validated_api_key(&self) -> Result<&str, String> {
        let key = self.api_key.trim();
        if key.is_empty() {
            return Err("POSTHOG_API_KEY is not configured.".into());
        }
        if key.len() > 256
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Err("POSTHOG_API_KEY contains invalid characters.".into());
        }
        Ok(key)
    }

    pub fn validated_host(&self) -> Result<String, String> {
        let raw = self.host.trim();
        if raw.is_empty() {
            return Err("POSTHOG_HOST must not be empty.".into());
        }
        if raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err("POSTHOG_HOST must not contain control characters or whitespace.".into());
        }
        let parsed = Url::parse(raw).map_err(|err| format!("Invalid POSTHOG_HOST: {err}"))?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err("POSTHOG_HOST must not embed credentials.".into());
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err("POSTHOG_HOST must not contain a query string or fragment.".into());
        }
        if parsed.host_str().is_none() {
            return Err("POSTHOG_HOST must include a host.".into());
        }
        match parsed.scheme() {
            "https" => {}
            "http" if self.allow_insecure_host && is_loopback(&parsed) => {}
            "http" => {
                return Err(
                    "POSTHOG_HOST must use https:// (plain http:// is only permitted for loopback hosts when POSTHOG_ALLOW_INSECURE_HOST=true)."
                        .into(),
                );
            }
            other => {
                return Err(format!(
                    "POSTHOG_HOST scheme '{other}' is not allowed; expected https."
                ));
            }
        }
        Ok(parsed.as_str().trim_end_matches('/').to_owned())
    }

    pub fn normalized_proxy_path(&self) -> Result<String, String> {
        let trimmed = self.proxy_path.trim().trim_end_matches('/');
        if !trimmed.starts_with('/')
            || trimmed.len() < 2
            || trimmed.contains("//")
            || trimmed.contains("..")
            || trimmed
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(format!(
                "Invalid POSTHOG_PROXY_PATH '{trimmed}'; must be a clean root-relative prefix like '/ingest'."
            ));
        }
        Ok(trimmed.to_owned())
    }

    #[must_use]
    pub fn effective_proxy_path(&self) -> String {
        self.normalized_proxy_path()
            .unwrap_or_else(|_| DEFAULT_POSTHOG_PROXY_PATH.to_owned())
    }

    #[must_use]
    pub fn normalized_person_profiles(&self) -> &'static str {
        if self.person_profiles.trim().eq_ignore_ascii_case("always") {
            "always"
        } else {
            "identified_only"
        }
    }

    #[must_use]
    pub fn normalized_app_name(&self) -> Option<&str> {
        let trimmed = self.app_name.trim();
        (!trimmed.is_empty()).then_some(trimmed)
    }

    #[must_use]
    pub fn timeout(&self) -> Duration {
        Duration::from_secs(
            self.timeout_secs
                .clamp(MIN_POSTHOG_TIMEOUT_SECS, MAX_POSTHOG_TIMEOUT_SECS),
        )
    }

    #[must_use]
    pub fn effective_flag_cache_ttl_secs(&self) -> u64 {
        self.flag_cache_ttl_secs.min(MAX_FLAG_CACHE_TTL_SECS)
    }

    /// Returns the browser cookie name written by `posthog-js` (`ph_<api_key>_posthog`) when a
    /// valid project API key is configured.
    #[must_use]
    pub fn device_id_cookie_name(&self) -> Option<String> {
        self.validated_api_key()
            .ok()
            .map(|key| format!("ph_{key}_posthog"))
    }
}

fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

fn sanitize_url_for_debug(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    match Url::parse(trimmed) {
        Ok(mut parsed) => {
            if !parsed.username().is_empty() || parsed.password().is_some() {
                let _ = parsed.set_username("[REDACTED]");
                let _ = parsed.set_password(None);
            }
            if parsed.query().is_some() {
                parsed.set_query(Some("[REDACTED]"));
            }
            parsed.set_fragment(None);
            parsed.to_string()
        }
        Err(_) => "[INVALID_URL]".into(),
    }
}
