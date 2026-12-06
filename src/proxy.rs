use std::sync::LazyLock;

use laravel::config::Section;
use laravel::http::client::Client;
use laravel::prelude::*;

use crate::config::PostHogConfig;

static PROXY_CLIENT: LazyLock<Client> = LazyLock::new(Client::for_provider);

const MAX_PROXY_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Strictly allowlisted PostHog ingest endpoints (never an open SSRF proxy).
fn is_allowed_posthog_path(path: &str) -> bool {
    let clean = path.trim_start_matches('/');
    if clean.is_empty()
        || clean.len() > 256
        || clean.contains("..")
        || clean.contains('\\')
        || clean.bytes().any(|b| b.is_ascii_control())
    {
        return false;
    }
    let lower = clean.to_ascii_lowercase();
    if lower.contains("%2e") || lower.contains("%2f") || lower.contains("%5c") {
        return false;
    }

    matches!(
        clean.trim_end_matches('/'),
        "e" | "capture" | "batch" | "s" | "decide" | "flags" | "i/v0/e" | "engage"
    ) || clean.starts_with("static/")
        || clean.starts_with("array/")
}

/// Optional first-party reverse proxy for PostHog browser ingest (`POST` / `GET` under
/// `POSTHOG_PROXY_PATH`, e.g. `/ingest/capture/`, `/ingest/decide/`).
///
/// - Fails closed (`404`) unless both `POSTHOG_ENABLED=true` and `POSTHOG_PROXY_ENABLED=true`.
/// - Strips all application cookies and authorization headers so session credentials never leak.
/// - Strictly allowlists PostHog ingest paths only.
pub async fn handle_proxy(
    Params(rest): Params<String>,
    config: Section<PostHogConfig>,
    request: Request,
) -> laravel::Result<Response> {
    if !config.enabled || !config.proxy_enabled {
        return Err(laravel::abort(404));
    }

    let host = config
        .validated_host()
        .map_err(|_| laravel::abort_with(503, "PostHog host is not configured."))?;

    let subpath = rest.trim_start_matches('/');
    if !is_allowed_posthog_path(subpath) {
        return Err(laravel::abort(404));
    }

    let mut target = format!("{host}/{subpath}");
    if let Some(query) = request.uri().query()
        && !query.is_empty()
        && !query.bytes().any(|b| b.is_ascii_control())
    {
        target.push('?');
        target.push_str(query);
    }

    let client_ip = request.ip();
    let forwarded_ip = (!client_ip.is_unspecified()).then(|| client_ip.to_string());

    let is_post = request.method().as_str().eq_ignore_ascii_case("POST");
    let upstream = if is_post {
        let body = request
            .content()
            .map(|b| b.to_vec())
            .unwrap_or_default();
        if body.len() > MAX_PROXY_BODY_BYTES {
            return Err(laravel::abort_with(413, "Analytics payload too large."));
        }
        let content_type = request
            .header("content-type")
            .unwrap_or("application/json")
            .to_owned();
        let mut req = PROXY_CLIENT.post(&target).timeout(config.timeout());
        if let Some(ref ip) = forwarded_ip {
            req = req.header("x-forwarded-for", ip);
        }
        req.body(body, content_type)
            .send()
            .await
            .map_err(|_| laravel::abort_with(502, "PostHog upstream request failed."))?
    } else {
        let mut req = PROXY_CLIENT.get(&target).timeout(config.timeout());
        if let Some(ref ip) = forwarded_ip {
            req = req.header("x-forwarded-for", ip);
        }
        req.send()
            .await
            .map_err(|_| laravel::abort_with(502, "PostHog upstream request failed."))?
    };

    let status = upstream.status().as_u16();
    let content_type = upstream
        .header("content-type")
        .unwrap_or("application/json")
        .to_owned();
    let bytes = upstream.bytes().to_vec();

    Ok(Response::new(bytes)
        .with_status(status)
        .with_header("content-type", content_type)
        .with_header("cache-control", "private, no-store")
        .with_header("x-content-type-options", "nosniff"))
}
