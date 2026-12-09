use std::net::IpAddr;
use std::sync::LazyLock;

use laravel::config::Section;
use laravel::http::StatusCode;
use laravel::http::client::Client;
use laravel::prelude::*;

use crate::config::PostHogConfig;

static PROXY_CLIENT: LazyLock<Client> = LazyLock::new(Client::for_provider);

const MAX_PROXY_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_FORWARDED_HEADER_BYTES: usize = 512;

/// Explicit crawler, scraper, preview-bot, and headless-browser User-Agent tokens.
/// Empty UAs are NOT matched here so synthetic test clients continue working.
const BOT_UA_MARKERS: &[&str] = &[
    "googlebot",
    "googleother",
    "adsbot-google",
    "mediapartners-google",
    "bingbot",
    "msnbot",
    "slurp",
    "duckduckbot",
    "baiduspider",
    "yandexbot",
    "yandex.com/bots",
    "applebot",
    "semrushbot",
    "ahrefsbot",
    "mj12bot",
    "dotbot",
    "petalbot",
    "bytespider",
    "gptbot",
    "oai-searchbot",
    "chatgpt-user",
    "claudebot",
    "claude-web",
    "anthropic-ai",
    "perplexitybot",
    "ccbot",
    "meta-externalagent",
    "facebookexternalhit",
    "twitterbot",
    "slackbot",
    "discordbot",
    "linkedinbot",
    "telegrambot",
    "whatsapp",
    "headlesschrome",
    "phantomjs",
    "puppeteer",
    "playwright",
    "selenium",
    "webdriver",
    "lighthouse",
    "pagespeed",
    "pingdom",
    "uptimerobot",
    "statuscake",
    "datadog",
    "curl/",
    "wget/",
    "python-requests",
    "python-urllib",
    "go-http-client",
    "libwww-perl",
    "scrapy",
    "crawler",
    "spider",
    "bot/",
    "bot;",
];

/// Returns `true` when `ua` contains an explicit bot/crawler/headless-automation marker.
pub fn is_bot_user_agent(ua: &str) -> bool {
    let trimmed = ua.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    BOT_UA_MARKERS.iter().any(|marker| lower.contains(marker))
}

fn is_ingest_event_path(subpath: &str) -> bool {
    matches!(
        subpath.trim_start_matches('/').trim_end_matches('/'),
        "e" | "capture" | "batch" | "s" | "i/v0/e" | "engage"
    )
}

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

fn sanitize_header(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_FORWARDED_HEADER_BYTES
        || trimmed.bytes().any(|b| b.is_ascii_control())
    {
        return None;
    }
    Some(trimmed.to_owned())
}

fn parse_valid_ip(raw: &str) -> Option<String> {
    let candidate = raw.trim().trim_matches('"');
    let parsed: IpAddr = candidate.parse().ok()?;
    (!parsed.is_unspecified()).then(|| parsed.to_string())
}

/// Resolves the best client IP for PostHog GeoIP:
/// `CF-Connecting-IP` -> `True-Client-IP` -> first valid IP in `X-Forwarded-For` -> `X-Real-IP` -> `request.ip()`.
fn resolve_client_ip(request: &Request) -> Option<String> {
    for header_name in ["cf-connecting-ip", "true-client-ip"] {
        if let Some(ip) = request.header(header_name).and_then(parse_valid_ip) {
            return Some(ip);
        }
    }
    if let Some(xff) = request.header("x-forwarded-for") {
        for part in xff.split(',') {
            if let Some(ip) = parse_valid_ip(part) {
                return Some(ip);
            }
        }
    }
    if let Some(ip) = request.header("x-real-ip").and_then(parse_valid_ip) {
        return Some(ip);
    }
    let ip = request.ip();
    (!ip.is_unspecified()).then(|| ip.to_string())
}

/// Optional first-party reverse proxy for PostHog browser ingest (`POST` / `GET` under
/// `POSTHOG_PROXY_PATH`, e.g. `/ingest/capture/`, `/ingest/decide/`).
///
/// - Fails closed (`404`) unless both `POSTHOG_ENABLED=true` and `POSTHOG_PROXY_ENABLED=true`.
/// - Strips all application cookies and authorization headers so session credentials never leak.
/// - Drops explicit bot/crawler User-Agents on ingest endpoints (`200 {"status":1}`) so search/AI
///   crawlers never pollute analytics.
/// - Forwards sanitized `User-Agent`, `Accept-Language`, `Content-Encoding`, and client IP
///   (`CF-Connecting-IP` / `X-Forwarded-For` / `X-Real-IP`) so PostHog populates `$browser`,
///   `$os`, `$device_type`, and GeoIP country/timezone.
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

    let user_agent = sanitize_header(request.header("user-agent"));
    if is_ingest_event_path(subpath)
        && user_agent.as_deref().is_some_and(is_bot_user_agent)
    {
        return Ok(Response::new(r#"{"status":1}"#)
            .with_status(StatusCode::OK)
            .with_header("content-type", "application/json")
            .with_header("cache-control", "private, no-store")
            .with_header("x-content-type-options", "nosniff")
            .with_header("x-posthog-proxy", "bot-filtered"));
    }

    let mut target = format!("{host}/{subpath}");
    if let Some(query) = request.uri().query()
        && !query.is_empty()
        && !query.bytes().any(|b| b.is_ascii_control())
    {
        target.push('?');
        target.push_str(query);
    }

    let forwarded_ip = resolve_client_ip(&request);
    let accept_language = sanitize_header(request.header("accept-language"));

    let is_post = request.method().as_str().eq_ignore_ascii_case("POST");
    let upstream = if is_post {
        let body = request
            .content()
            .map(|b| b.to_vec())
            .unwrap_or_default();
        if body.len() > MAX_PROXY_BODY_BYTES {
            return Err(laravel::abort_with(413, "Analytics payload too large."));
        }
        let content_type = sanitize_header(request.header("content-type"))
            .unwrap_or_else(|| "application/json".to_owned());
        let mut req = PROXY_CLIENT.post(&target).timeout(config.timeout());
        if let Some(ref ip) = forwarded_ip {
            req = req.header("x-forwarded-for", ip).header("x-real-ip", ip);
        }
        if let Some(ref ua) = user_agent {
            req = req.header("user-agent", ua);
        }
        if let Some(ref lang) = accept_language {
            req = req.header("accept-language", lang);
        }
        if let Some(ce) = sanitize_header(request.header("content-encoding")) {
            req = req.header("content-encoding", ce);
        }
        req.body(body, content_type)
            .send()
            .await
            .map_err(|_| laravel::abort_with(502, "PostHog upstream request failed."))?
    } else {
        let mut req = PROXY_CLIENT.get(&target).timeout(config.timeout());
        if let Some(ref ip) = forwarded_ip {
            req = req.header("x-forwarded-for", ip).header("x-real-ip", ip);
        }
        if let Some(ref ua) = user_agent {
            req = req.header("user-agent", ua);
        }
        if let Some(ref lang) = accept_language {
            req = req.header("accept-language", lang);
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
