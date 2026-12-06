#![forbid(unsafe_code)]
//! Host-agnostic PostHog integration for Laravel for Rust.
//!
//! Works with PostHog US Cloud, EU Cloud, or self-hosted PostHog instances (`POSTHOG_HOST`).
//! Register [`PostHogServiceProvider`] in `src/app.rs` to inject [`PostHogClient`] anywhere and
//! optionally expose a stripped, allowlisted first-party reverse proxy (`POSTHOG_PROXY_ENABLED=true`).

pub mod client;
pub mod config;
pub mod proxy;
pub mod types;

use crate::client::CapturedPostHogDeviceId;
use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;
use laravel::http::middleware::PreventRequestForgery;
use laravel::http::{Middleware, Next, Request, Response};

pub use crate::client::{PostHogClient, parse_device_id_from_cookie};
pub use crate::config::{
    DEFAULT_POSTHOG_HOST, DEFAULT_POSTHOG_PROXY_PATH, DEFAULT_POSTHOG_TIMEOUT_SECS, PostHogConfig,
};
pub use crate::types::{
    CaptureEvent, FeatureFlagsResponse, MAX_BATCH_EVENTS, PostHogClientConfig, PostHogError,
};

#[derive(Debug, Clone)]
struct CapturePostHogDeviceId {
    api_key: String,
    cookie_name: String,
}

impl Middleware for CapturePostHogDeviceId {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        if let Some(raw_cookie) = request.cookie(&self.cookie_name)
            && let Some(device_id) = parse_device_id_from_cookie(&raw_cookie)
        {
            request.extensions_mut().insert(CapturedPostHogDeviceId {
                api_key: self.api_key.clone(),
                device_id,
            });
        }
        Ok(next.run(request).await)
    }
}

/// Registers [`PostHogClient`] singleton and optional first-party reverse proxy routes.
pub struct PostHogServiceProvider;

impl ServiceProvider for PostHogServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        let cfg = app.config().section::<PostHogConfig>().clone();
        app.singleton(async |app| {
            let config = app.config().section::<PostHogConfig>().clone();
            Ok(PostHogClient::new(config))
        });

        // Capture `posthog-js`'s plaintext browser cookie before `EncryptCookies` drops
        // non-Laravel cookies on `web` routes, without clobbering any app `EncryptCookies` config.
        if let Ok(api_key) = cfg.validated_api_key()
            && let Some(cookie_name) = cfg.device_id_cookie_name()
        {
            let middleware = CapturePostHogDeviceId {
                api_key: api_key.to_owned(),
                cookie_name,
            };
            app.middleware().web(move |web| {
                web.prepend(middleware);
            });
        }

        let prefix = cfg
            .normalized_proxy_path()
            .unwrap_or_else(|_| DEFAULT_POSTHOG_PROXY_PATH.to_owned());
        let wildcard = format!("{prefix}/{{*rest}}");
        app.routing().routes(move |route| {
            route
                .post(&wildcard, proxy::handle_proxy)
                .without_middleware::<PreventRequestForgery>();
            route.get(&wildcard, proxy::handle_proxy);
        });
    }
}
