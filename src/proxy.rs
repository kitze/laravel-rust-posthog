use std::net::IpAddr;
use std::sync::LazyLock;

use laravel::config::Section;
use laravel::http::StatusCode;
use laravel::http::client::{Client, StreamedResponse};
use laravel::prelude::*;
use laravel::stream::StreamExt;
use laravel::task;

use crate::config::PostHogConfig;

static PROXY_CLIENT: LazyLock<Client> = LazyLock::new(Client::for_provider);

const MAX_PROXY_BODY_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_PROXY_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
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

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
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

fn sanitize_user_agent(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_control()) {
        return None;
    }
    let truncated = truncate_utf8(trimmed, MAX_FORWARDED_HEADER_BYTES);
    (!truncated.is_empty()).then(|| truncated.to_owned())
}

fn is_public_routable_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
            let is_this_network = octets[0] == 0;
            let is_reserved = octets[0] >= 240;
            !(v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || is_cgnat
                || is_this_network
                || is_reserved)
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            let is_unique_local = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            !(v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || is_unique_local
                || is_link_local)
        }
    }
}

fn parse_public_ip(raw: &str) -> Option<String> {
    let candidate = raw.trim().trim_matches('"');
    let parsed: IpAddr = candidate.parse().ok()?;
    let canonical = parsed.to_canonical();
    is_public_routable_ip(canonical).then(|| canonical.to_string())
}

/// Resolves the best public client IP for PostHog GeoIP.
///
/// Defaults to Laravel's framework-resolved `request.ip()` so untrusted clients cannot spoof
/// GeoIP headers. Only inspects `CF-Connecting-IP`, `True-Client-IP`, right-to-left
/// `X-Forwarded-For`, and `X-Real-IP` when `trust_forwarded_headers` is explicitly enabled,
/// rejecting private, loopback, link-local, CGNAT, and other bogon addresses.
fn resolve_client_ip(request: &Request, trust_forwarded_headers: bool) -> Option<String> {
    if trust_forwarded_headers {
        for header_name in ["cf-connecting-ip", "true-client-ip"] {
            if let Some(ip) = request.header(header_name).and_then(parse_public_ip) {
                return Some(ip);
            }
        }
        if let Some(xff) = request.header("x-forwarded-for") {
            for part in xff.rsplit(',').take(32) {
                if let Some(ip) = parse_public_ip(part) {
                    return Some(ip);
                }
            }
        }
        if let Some(ip) = request.header("x-real-ip").and_then(parse_public_ip) {
            return Some(ip);
        }
    }
    let ip = request.ip().to_canonical();
    is_public_routable_ip(ip).then(|| ip.to_string())
}

async fn read_bounded_body(upstream: StreamedResponse, limit: usize) -> laravel::Result<Vec<u8>> {
    if let Some(content_len) = upstream
        .header("content-length")
        .and_then(|v| v.trim().parse::<u64>().ok())
        && content_len > limit as u64
    {
        return Err(laravel::abort_with(
            502,
            "PostHog upstream response too large.",
        ));
    }

    let mut chunks = upstream.chunks();
    let mut bytes = Vec::new();
    while let Some(chunk_res) = chunks.next().await {
        let chunk = chunk_res
            .map_err(|_| laravel::abort_with(502, "PostHog upstream response failed."))?;
        if chunk.len() > limit.saturating_sub(bytes.len()) {
            return Err(laravel::abort_with(
                502,
                "PostHog upstream response too large.",
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

/// Optional first-party reverse proxy for PostHog browser ingest (`POST` / `GET` under
/// `POSTHOG_PROXY_PATH`, e.g. `/ingest/capture/`, `/ingest/decide/`).
///
/// - Fails closed (`404`) unless both `POSTHOG_ENABLED=true` and `POSTHOG_PROXY_ENABLED=true`.
/// - Strips all application cookies and authorization headers so session credentials never leak.
/// - Drops explicit bot/crawler User-Agents on ingest endpoints (`200 {"status":1}`) so search/AI
///   crawlers never pollute analytics.
/// - Forwards sanitized `User-Agent` (UTF-8-safely truncated), `Accept-Language`,
///   `Content-Encoding`, and public client IP (defaulting to Laravel's `request.ip()`; forwarded
///   headers are only inspected when `POSTHOG_PROXY_TRUST_FORWARDED_HEADERS=true`) so PostHog
///   populates `$browser`, `$os`, `$device_type`, and GeoIP country/timezone.
/// - Caps upstream response body buffering at [`MAX_PROXY_RESPONSE_BYTES`].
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

    let raw_user_agent = request.header("user-agent");
    let user_agent = sanitize_user_agent(raw_user_agent);
    if is_ingest_event_path(subpath) && raw_user_agent.is_some_and(is_bot_user_agent) {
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

    let forwarded_ip = resolve_client_ip(&request, config.proxy_trust_forwarded_headers);
    let accept_language = sanitize_header(request.header("accept-language"));

    let is_post = request.method().as_str().eq_ignore_ascii_case("POST");
    let timeout = config.timeout();
    let (status, content_type, bytes) = task::timeout(timeout, async {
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
            let mut req = PROXY_CLIENT.post(&target).timeout(timeout);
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
                .stream()
                .await
                .map_err(|_| laravel::abort_with(502, "PostHog upstream request failed."))?
        } else {
            let mut req = PROXY_CLIENT.get(&target).timeout(timeout);
            if let Some(ref ip) = forwarded_ip {
                req = req.header("x-forwarded-for", ip).header("x-real-ip", ip);
            }
            if let Some(ref ua) = user_agent {
                req = req.header("user-agent", ua);
            }
            if let Some(ref lang) = accept_language {
                req = req.header("accept-language", lang);
            }
            req.stream()
                .await
                .map_err(|_| laravel::abort_with(502, "PostHog upstream request failed."))?
        };

        let status = upstream.status().as_u16();
        let content_type = sanitize_header(upstream.header("content-type"))
            .unwrap_or_else(|| "application/json".to_owned());
        let bytes = read_bounded_body(upstream, MAX_PROXY_RESPONSE_BYTES).await?;
        Ok((status, content_type, bytes))
    })
    .await
    .map_err(|_| laravel::abort_with(504, "PostHog upstream request timed out."))??;

    Ok(Response::new(bytes)
        .with_status(status)
        .with_header("content-type", content_type)
        .with_header("cache-control", "private, no-store")
        .with_header("x-content-type-options", "nosniff"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_user_agent_truncates_utf8_safely_on_char_boundary() {
        let two_byte_boundary = format!("{}é", "a".repeat(MAX_FORWARDED_HEADER_BYTES - 1));
        let truncated = sanitize_user_agent(Some(&two_byte_boundary)).expect("not dropped");
        assert_eq!(truncated.len(), MAX_FORWARDED_HEADER_BYTES - 1);
        assert!(truncated.is_char_boundary(truncated.len()));

        let four_byte_boundary = format!("{}🚀tail", "a".repeat(MAX_FORWARDED_HEADER_BYTES - 2));
        let truncated_emoji = sanitize_user_agent(Some(&four_byte_boundary)).expect("not dropped");
        assert_eq!(truncated_emoji.len(), MAX_FORWARDED_HEADER_BYTES - 2);
        assert!(truncated_emoji.ends_with('a'));

        let all_multibyte = "é".repeat(300);
        let truncated_multi = sanitize_user_agent(Some(&all_multibyte)).expect("not dropped");
        assert_eq!(truncated_multi.len(), MAX_FORWARDED_HEADER_BYTES);
        assert_eq!(truncated_multi.chars().count(), MAX_FORWARDED_HEADER_BYTES / 2);

        // Control chars are still rejected.
        assert_eq!(sanitize_user_agent(Some("Mozilla/5.0\r\nX-Injected: 1")), None);
    }

    #[test]
    fn whatsapp_ua_is_not_filtered_as_bot() {
        assert!(!is_bot_user_agent("WhatsApp/2.24.12 i"));
        assert!(!is_bot_user_agent(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 WhatsApp/2.24.12"
        ));
        assert!(is_bot_user_agent("Googlebot/2.1"));
    }
}
