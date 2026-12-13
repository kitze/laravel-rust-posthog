use std::collections::BTreeMap;

use laravel::http::{Request, Response};
use laravel::http::client;
use laravel::prelude::Inject;
use laravel::testing::prelude::*;
use laravel_rust_posthog::proxy::{MAX_PROXY_RESPONSE_BYTES, is_bot_user_agent};
use laravel_rust_posthog::{
    CaptureEvent, PostHogClient, PostHogConfig, PostHogError, PostHogServiceProvider,
    parse_device_id_from_cookie,
};
use serde_json::{Value, json};

fn create_self_hosted() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(PostHogServiceProvider);
        })
        .with_envs([
            ("CACHE_STORE", "memory"),
            ("POSTHOG_ENABLED", "true"),
            ("POSTHOG_API_KEY", "phc_test_kitze_key"),
            ("POSTHOG_HOST", "https://posthog.server.kitze.io"),
            ("POSTHOG_APP_NAME", "flavors.design"),
            ("POSTHOG_PROXY_ENABLED", "true"),
            ("POSTHOG_PROXY_PATH", "/ingest"),
            ("POSTHOG_RESPECT_CONSENT", "true"),
            ("POSTHOG_SESSION_RECORDING", "false"),
        ])
        .create()
}

fn create_disabled() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(PostHogServiceProvider);
        })
        .with_envs([("CACHE_STORE", "memory"), ("POSTHOG_ENABLED", "false")])
        .create()
}

#[test]
fn config_redaction_url_validation_and_cookie_device_id_parsing() {
    let mut cfg = PostHogConfig::new("phc_secret_proj_key", "https://posthog.server.kitze.io");
    cfg.personal_api_key = Some("phx_personal_super_secret".into());
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("phc_secret_proj_key"));
    assert!(!dbg.contains("phx_personal_super_secret"));
    assert!(dbg.contains("[REDACTED]"));
    let client_dbg = format!("{:?}", PostHogClient::new(cfg.clone()));
    assert!(!client_dbg.contains("phc_secret_proj_key"));
    assert!(!client_dbg.contains("phx_personal_super_secret"));

    cfg.host = "http://posthog.evil.com".into();
    assert!(cfg.validated_host().is_err());

    cfg.host = "http://127.0.0.1:8000".into();
    assert!(cfg.validated_host().is_err());
    cfg.allow_insecure_host = true;
    assert_eq!(cfg.validated_host().unwrap(), "http://127.0.0.1:8000");

    let encoded_cookie = "%7B%22distinct_id%22%3A%22anon_1%22%2C%22%24device_id%22%3A%22dev-uuid-1234%22%7D";
    assert_eq!(
        parse_device_id_from_cookie(encoded_cookie).as_deref(),
        Some("dev-uuid-1234")
    );
    assert_eq!(
        parse_device_id_from_cookie(r#"{"$device_id":"bad id with spaces"}"#),
        None
    );
}

#[laravel::test(app = create_disabled)]
async fn disabled_posthog_noops_and_proxy_returns_404(app: Application) -> laravel::Result<()> {
    let http = client::fake();
    let ph = app.resolve::<PostHogClient>().await;
    assert!(!ph.is_active());
    assert!(!ph.client_config(Some(true)).enabled);
    ph.capture(&CaptureEvent::new("signup", "user_1")).await?;
    ph.alias("", "").await?;
    ph.group_identify("", "", BTreeMap::new()).await?;
    assert!(!ph.is_feature_enabled("new_ui", "user_1").await?);
    assert!(http.recorded().is_empty());

    app.post("/ingest/capture/")
        .body("{}")
        .await
        .assert_not_found();

    Ok(())
}

#[laravel::test(app = create_self_hosted)]
async fn capture_batch_exceptions_cached_flags_consent_and_safe_proxy_work(
    app: Application,
) -> laravel::Result<()> {
    let http = client::fake()
        .with(
            "https://posthog.server.kitze.io/capture/",
            client::response().status(200).json(json!({ "status": 1 })),
        )
        .with(
            "https://posthog.server.kitze.io/batch/",
            client::response().status(200).json(json!({ "status": 1 })),
        )
        .with(
            "https://posthog.server.kitze.io/decide/?v=3",
            client::response().status(200).json(json!({
                "featureFlags": {
                    "ai_remix_v2": true,
                    "pricing_copy": "annual_first"
                },
                "featureFlagPayloads": {
                    "pricing_copy": { "discount": 30 }
                }
            })),
        );

    let ph = app.resolve::<PostHogClient>().await;
    assert!(ph.is_active());

    // Consent gating: respect_consent=true disables client_config until consented!
    assert!(!ph.client_config(None).enabled);
    assert!(!ph.client_config(Some(false)).enabled);
    let active_client_cfg = ph.client_config(Some(true));
    assert!(active_client_cfg.enabled);
    assert_eq!(active_client_cfg.api_host.as_deref(), Some("/ingest"));
    assert_eq!(active_client_cfg.app_name.as_deref(), Some("flavors.design"));

    // Capture with $device_id + $groups.
    ph.capture(
        &CaptureEvent::new("checkout.completed", "user_42")
            .device_id("dev-browser-99")
            .prop("plan", "pro-annual")
            .group("workspace", "ws_7"),
    )
    .await?;

    // Batch + exception capture.
    ph.capture_batch(&[
        CaptureEvent::new("flavor.copied", "user_42").prop("slug", "quiet-dark"),
        CaptureEvent::new("flavor.voted", "user_42").prop("value", 1),
    ])
    .await?;
    ph.capture_exception("user_42", "BillingError", "Polar timeout", BTreeMap::new())
        .await?;

    // Cached feature flags: calling twice only hits PostHog /decide once!
    let flags1 = ph
        .evaluate_flags("user_42", BTreeMap::new(), BTreeMap::new())
        .await?;
    assert!(flags1.is_enabled("ai_remix_v2"));
    assert_eq!(flags1.variant("pricing_copy"), Some("annual_first"));
    let _flags2 = ph
        .evaluate_flags("user_42", BTreeMap::new(), BTreeMap::new())
        .await?;

    let decide_calls = http
        .recorded()
        .iter()
        .filter(|(req, _)| req.url().contains("/decide/"))
        .count();
    assert_eq!(decide_calls, 1);

    // First-party reverse proxy forwards allowlisted /ingest/capture/ and strips app cookies!
    app.post("/ingest/capture/")
        .header("cookie", "flavors_session=super_secret_session_cookie")
        .header("content-type", "application/json")
        .body(r#"{"event":"$pageview"}"#)
        .await
        .assert_ok();

    let proxied = http
        .recorded()
        .into_iter()
        .last()
        .expect("proxied capture call");
    assert_eq!(proxied.0.header("cookie"), None);

    // Non-allowlisted paths on the proxy are rejected with 404 (never an open SSRF proxy).
    app.get("/ingest/api/projects/1/query")
        .await
        .assert_not_found();

    let first_body: Value = serde_json::from_slice(http.recorded()[0].0.body()).expect("json");
    assert_eq!(first_body["properties"]["$device_id"], "dev-browser-99");
    assert_eq!(first_body["properties"]["app"], "flavors.design");

    Ok(())
}

fn create_web_and_proxy_app() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(PostHogServiceProvider);
        })
        .with_middleware(|middleware, _| {
            middleware.trust_proxies(["*"]);
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.get(
                    "/web-device-id",
                    async |ph: Inject<PostHogClient>, request: Request| -> Response {
                        let id = ph.extract_device_id(&request).unwrap_or_default();
                        Response::new(id)
                    },
                );
            });
        })
        .with_envs([
            ("APP_KEY", "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
            ("CACHE_STORE", "memory"),
            ("POSTHOG_ENABLED", "true"),
            ("POSTHOG_API_KEY", "phc_test_kitze_key"),
            ("POSTHOG_HOST", "https://posthog.server.kitze.io"),
            ("POSTHOG_PROXY_ENABLED", "true"),
            ("POSTHOG_PROXY_PATH", "/ingest"),
            ("POSTHOG_PROXY_TRUST_FORWARDED_HEADERS", "true"),
        ])
        .create()
}

fn create_untrusted_proxy_app() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(PostHogServiceProvider);
        })
        .with_envs([
            ("CACHE_STORE", "memory"),
            ("POSTHOG_ENABLED", "true"),
            ("POSTHOG_API_KEY", "phc_test_kitze_key"),
            ("POSTHOG_HOST", "https://posthog.server.kitze.io"),
            ("POSTHOG_PROXY_ENABLED", "true"),
            ("POSTHOG_PROXY_PATH", "/ingest"),
        ])
        .create()
}

#[laravel::test(app = create_web_and_proxy_app)]
async fn web_cookie_extraction_flag_cache_isolation_errors_and_proxy_ip_work(
    app: Application,
) -> laravel::Result<()> {
    let http = client::fake()
        .with(
            "https://posthog.server.kitze.io/decide/?v=3",
            client::sequence()
                .push(client::response().status(200).json(json!({
                    "featureFlags": { "flag_a": true },
                    "errorsWhileComputingFlags": false
                })))
                .push(client::response().status(200).json(json!({
                    "featureFlags": { "flag_a": false },
                    "errorsWhileComputingFlags": false
                })))
                .push(client::response().status(200).json(json!({
                    "featureFlags": {},
                    "errorsWhileComputingFlags": true
                })))
                .push(client::response().status(200).json(json!({
                    "featureFlags": { "recovered": true },
                    "errorsWhileComputingFlags": false
                }))),
        )
        .with(
            "https://posthog.server.kitze.io/capture/",
            client::response().status(200).json(json!({ "status": 1 })),
        );

    // 1. Plaintext posthog-js cookie survives EncryptCookies on `web` routes!
    let encoded_cookie =
        "%7B%22distinct_id%22%3A%22anon_1%22%2C%22%24device_id%22%3A%22dev-web-cookie-77%22%7D";
    let resp = app
        .get("/web-device-id")
        .header(
            "cookie",
            format!("ph_phc_test_kitze_key_posthog={encoded_cookie}"),
        )
        .await;
    resp.assert_ok();
    assert_eq!(resp.text(), "dev-web-cookie-77");

    // 2. Flag cache keys are scoped by project api_key (no cross-project cache bleed).
    let client_a = PostHogClient::new(PostHogConfig::new(
        "phc_project_a",
        "https://posthog.server.kitze.io",
    ));
    let client_b = PostHogClient::new(PostHogConfig::new(
        "phc_project_b",
        "https://posthog.server.kitze.io",
    ));
    assert!(client_a.is_feature_enabled("flag_a", "user_same").await?);
    assert!(!client_b.is_feature_enabled("flag_a", "user_same").await?);

    // 3. Responses with `errorsWhileComputingFlags: true` are NOT cached.
    let errored = client_a
        .evaluate_flags("user_transient", BTreeMap::new(), BTreeMap::new())
        .await?;
    assert!(errored.errors_while_computing_flags);
    assert!(!errored.is_enabled("recovered"));

    let recovered = client_a
        .evaluate_flags("user_transient", BTreeMap::new(), BTreeMap::new())
        .await?;
    assert!(!recovered.errors_while_computing_flags);
    assert!(recovered.is_enabled("recovered"));

    // 4. Reverse proxy forwards trusted client IP (preferring CF-Connecting-IP), User-Agent,
    //    Accept-Language, and Content-Encoding while dropping explicit bot UAs before upstream!
    let count_before_human = http.recorded().len();
    app.post("/ingest/capture/")
        .header("cf-connecting-ip", "198.51.100.77")
        .header("x-forwarded-for", "10.0.0.1")
        .header("user-agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36")
        .header("accept-language", "en-US,en;q=0.9")
        .header("content-type", "application/json")
        .body(r#"{"event":"$pageview"}"#)
        .await
        .assert_ok();
    assert_eq!(http.recorded().len(), count_before_human + 1);
    let proxied = http
        .recorded()
        .into_iter()
        .last()
        .expect("proxied capture call");
    assert_eq!(proxied.0.header("x-forwarded-for"), Some("198.51.100.77"));
    assert_eq!(proxied.0.header("x-real-ip"), Some("198.51.100.77"));
    assert!(
        proxied
            .0
            .header("user-agent")
            .is_some_and(|ua| ua.contains("Chrome/131"))
    );
    assert_eq!(proxied.0.header("accept-language"), Some("en-US,en;q=0.9"));

    // 5. Fallback to X-Forwarded-For walking right-to-left past private/loopback hops.
    app.post("/ingest/capture/")
        .header("x-forwarded-for", "198.51.100.1, 203.0.113.42, 10.0.0.1, 127.0.0.1")
        .header("content-type", "application/json")
        .body(r#"{"event":"$pageview"}"#)
        .await
        .assert_ok();
    let proxied_xff = http
        .recorded()
        .into_iter()
        .last()
        .expect("proxied xff capture call");
    assert_eq!(proxied_xff.0.header("x-forwarded-for"), Some("203.0.113.42"));

    // 5b. Bogon / private / loopback / link-local / CGNAT / IPv6-local IPs are never forwarded.
    for bogon in [
        "127.0.0.1",
        "10.0.0.5",
        "192.168.1.10",
        "172.16.0.9",
        "169.254.169.254",
        "100.64.0.1",
        "::1",
        "fc00::1",
        "fe80::1",
        "::ffff:127.0.0.1",
    ] {
        app.post("/ingest/capture/")
            .header("cf-connecting-ip", bogon)
            .header("x-forwarded-for", bogon)
            .header("x-real-ip", bogon)
            .header("content-type", "application/json")
            .body(r#"{"event":"$pageview"}"#)
            .await
            .assert_ok();
        let proxied_bogon = http
            .recorded()
            .into_iter()
            .last()
            .expect("proxied bogon capture call");
        assert_eq!(
            proxied_bogon.0.header("x-forwarded-for"),
            None,
            "bogon IP {bogon} should not be forwarded"
        );
        assert_eq!(
            proxied_bogon.0.header("x-real-ip"),
            None,
            "bogon IP {bogon} should not be forwarded as x-real-ip"
        );
    }

    // 5c. WhatsApp in-app browser UAs are NOT falsely filtered as bots.
    let whatsapp_ua = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 WhatsApp/2.24.12";
    assert!(!is_bot_user_agent(whatsapp_ua));
    let count_before_wa = http.recorded().len();
    app.post("/ingest/capture/")
        .header("user-agent", whatsapp_ua)
        .header("content-type", "application/json")
        .body(r#"{"event":"$pageview"}"#)
        .await
        .assert_ok();
    assert_eq!(http.recorded().len(), count_before_wa + 1);

    // 5d. Long UAs (> 512 bytes) are truncated safely instead of being dropped entirely.
    let long_ua = format!("Mozilla/5.0 ({}) Safari/605.1.15", "x".repeat(600));
    assert!(long_ua.len() > 512);
    app.post("/ingest/capture/")
        .header("user-agent", &long_ua)
        .header("content-type", "application/json")
        .body(r#"{"event":"$pageview"}"#)
        .await
        .assert_ok();
    let proxied_long_ua = http
        .recorded()
        .into_iter()
        .last()
        .expect("proxied long-ua capture call");
    let forwarded_ua = proxied_long_ua
        .0
        .header("user-agent")
        .expect("long UA should be truncated, not dropped");
    assert_eq!(forwarded_ua.len(), 512);
    assert!(forwarded_ua.starts_with("Mozilla/5.0 ("));

    // 6. Explicit crawler / bot UAs (including padded long UAs) are dropped cleanly before upstream!
    let padded_bot_ua = format!("{} Googlebot/2.1", "a".repeat(600));
    let count_before_bots = http.recorded().len();
    for bot_ua in [
        "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
        "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.0.0 Safari/537.36",
        "Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)",
        "curl/8.7.1",
        padded_bot_ua.as_str(),
    ] {
        app.post("/ingest/capture/")
            .header("user-agent", bot_ua)
            .header("content-type", "application/json")
            .body(r#"{"event":"$pageview"}"#)
            .await
            .assert_ok()
            .assert_header("x-posthog-proxy", "bot-filtered");
    }
    assert_eq!(http.recorded().len(), count_before_bots);

    Ok(())
}

#[laravel::test(app = create_untrusted_proxy_app)]
async fn proxy_ignores_forwarded_headers_by_default_and_caps_upstream_response(
    app: Application,
) -> laravel::Result<()> {
    let oversized = vec![b'x'; MAX_PROXY_RESPONSE_BYTES + 1];
    let http = client::fake()
        .with(
            "https://posthog.server.kitze.io/capture/",
            client::response().status(200).json(json!({ "status": 1 })),
        )
        .with(
            "https://posthog.server.kitze.io/static/huge.js",
            client::response()
                .status(200)
                .header("content-type", "application/javascript")
                .body(oversized),
        )
        .with(
            "https://posthog.server.kitze.io/static/huge-header.js",
            client::response()
                .status(200)
                .header("content-type", "application/javascript")
                .header(
                    "content-length",
                    &(MAX_PROXY_RESPONSE_BYTES + 1).to_string(),
                )
                .body("small"),
        );

    // By default (POSTHOG_PROXY_TRUST_FORWARDED_HEADERS=false), spoofed forwarding headers are ignored.
    app.post("/ingest/capture/")
        .header("cf-connecting-ip", "198.51.100.77")
        .header("true-client-ip", "198.51.100.88")
        .header("x-forwarded-for", "203.0.113.42")
        .header("x-real-ip", "203.0.113.99")
        .header("content-type", "application/json")
        .body(r#"{"event":"$pageview"}"#)
        .await
        .assert_ok();
    let proxied = http
        .recorded()
        .into_iter()
        .last()
        .expect("proxied untrusted capture call");
    assert_eq!(proxied.0.header("x-forwarded-for"), None);
    assert_eq!(proxied.0.header("x-real-ip"), None);

    // Oversized upstream bodies (streamed or via Content-Length) are rejected with 502.
    app.get("/ingest/static/huge.js")
        .await
        .assert_status(502);
    app.get("/ingest/static/huge-header.js")
        .await
        .assert_status(502);

    Ok(())
}

fn create_disabled_proxy_with_app_route() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(PostHogServiceProvider);
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.get("/ingest/{*rest}", async || -> Response {
                    Response::new("app-owned-ingest")
                });
            });
        })
        .with_envs([
            ("CACHE_STORE", "memory"),
            ("POSTHOG_ENABLED", "true"),
            ("POSTHOG_API_KEY", "phc_test_kitze_key"),
            ("POSTHOG_HOST", "https://posthog.server.kitze.io"),
            ("POSTHOG_PROXY_ENABLED", "false"),
        ])
        .create()
}

fn create_invalid_proxy_path_app() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(PostHogServiceProvider);
        })
        .with_envs([
            ("CACHE_STORE", "memory"),
            ("POSTHOG_ENABLED", "true"),
            ("POSTHOG_API_KEY", "phc_test_kitze_key"),
            ("POSTHOG_HOST", "https://posthog.server.kitze.io"),
            ("POSTHOG_PROXY_ENABLED", "true"),
            ("POSTHOG_PROXY_PATH", "analytics"),
        ])
        .create()
}

#[laravel::test(app = create_disabled_proxy_with_app_route)]
async fn disabled_proxy_does_not_claim_app_routes(app: Application) -> laravel::Result<()> {
    let resp = app.get("/ingest/custom").await;
    resp.assert_ok();
    assert_eq!(resp.text(), "app-owned-ingest");
    Ok(())
}

#[laravel::test(app = create_invalid_proxy_path_app)]
async fn invalid_proxy_path_falls_back_consistently_in_server_and_client_config(
    app: Application,
) -> laravel::Result<()> {
    let _http = client::fake().with(
        "https://posthog.server.kitze.io/capture/",
        client::response().status(200).json(json!({ "status": 1 })),
    );

    let ph = app.resolve::<PostHogClient>().await;
    let client_cfg = ph.client_config(Some(true));
    assert_eq!(client_cfg.api_host.as_deref(), Some("/ingest"));

    app.post("/ingest/capture/")
        .header("content-type", "application/json")
        .body(r#"{"event":"$pageview"}"#)
        .await
        .assert_ok();

    let mut custom_cfg = PostHogConfig::new("phc_test", "https://posthog.server.kitze.io");
    custom_cfg.proxy_enabled = true;
    custom_cfg.proxy_path = "/analytics/".into();
    assert_eq!(
        PostHogClient::new(custom_cfg)
            .client_config(Some(true))
            .api_host
            .as_deref(),
        Some("/analytics")
    );

    Ok(())
}

#[laravel::test(app = create_self_hosted)]
async fn malformed_flags_flag_errors_trimmed_ids_exception_extra_and_groups(
    app: Application,
) -> laravel::Result<()> {
    let http = client::fake()
        .with(
            "https://posthog.server.kitze.io/decide/?v=3",
            client::sequence()
                .push(client::response().status(200).json(json!({})))
                .push(client::response().status(200).json(json!({
                    "featureFlags": { "rollout": true },
                    "errorsWhileComputingFlags": false
                })))
                .push(client::response().status(200).json(json!({
                    "featureFlags": { "known_false": false },
                    "errorsWhileComputingFlags": true
                })))
                .push(client::response().status(200).json(json!({
                    "featureFlags": { "missing_during_err": true },
                    "errorsWhileComputingFlags": false
                }))),
        )
        .with(
            "https://posthog.server.kitze.io/capture/",
            client::response().status(200).json(json!({ "status": 1 })),
        )
        .with(
            "https://posthog.server.kitze.io/batch/",
            client::response().status(200).json(json!({ "status": 1 })),
        );

    let ph = app.resolve::<PostHogClient>().await;

    // 1. Malformed `{}` response without `featureFlags` errors and is NOT cached.
    let err = ph
        .is_feature_enabled("rollout", "user_malformed")
        .await
        .expect_err("missing featureFlags must fail");
    assert!(matches!(err, PostHogError::Api { .. }));
    assert!(ph.is_feature_enabled("rollout", "user_malformed").await?);

    // 2. `errorsWhileComputingFlags: true` errors when requested flag is absent,
    //    but still returns an explicitly present flag, and recovers on retry.
    let eval_err = ph
        .is_feature_enabled("missing_during_err", "user_flag_err")
        .await
        .expect_err("absent flag during compute error must fail");
    assert!(matches!(
        eval_err,
        PostHogError::FlagEvaluation(ref key) if key == "missing_during_err"
    ));
    assert!(ph.is_feature_enabled("missing_during_err", "user_flag_err").await?);

    // Explicitly returned `false` with `errorsWhileComputingFlags: true` is returned as Ok(false).
    let _http2 = client::fake().with(
        "https://posthog.server.kitze.io/decide/?v=3",
        client::response().status(200).json(json!({
            "featureFlags": { "known_false": false },
            "errorsWhileComputingFlags": true
        })),
    );
    assert!(!ph.is_feature_enabled("known_false", "user_partial_ok").await?);

    // 3. Distinct IDs are consistently trimmed across capture, batch, identify, and decide.
    let http3 = client::fake()
        .with(
            "https://posthog.server.kitze.io/capture/",
            client::response().status(200).json(json!({ "status": 1 })),
        )
        .with(
            "https://posthog.server.kitze.io/batch/",
            client::response().status(200).json(json!({ "status": 1 })),
        )
        .with(
            "https://posthog.server.kitze.io/decide/?v=3",
            client::response().status(200).json(json!({
                "featureFlags": { "a": true }
            })),
        );

    ph.capture(&CaptureEvent::new("ev1", "  user_42  ")).await?;
    ph.capture_batch(&[CaptureEvent::new("ev2", "  user_42  ")])
        .await?;
    ph.identify("  user_42  ", None, BTreeMap::new(), BTreeMap::new())
        .await?;
    let _ = ph
        .evaluate_flags("  user_42  ", BTreeMap::new(), BTreeMap::new())
        .await?;

    let mut extra = BTreeMap::new();
    extra.insert("$exception_type".into(), json!("OverwrittenType"));
    extra.insert("$exception_message".into(), json!("OverwrittenMsg"));
    extra.insert("$exception_list".into(), json!("bad"));
    extra.insert("route".into(), json!("/checkout"));
    ph.capture_exception("  user_42  ", "RealType", "RealMsg", extra)
        .await?;

    let recorded = http3.recorded();
    let cap_body: Value = serde_json::from_slice(recorded[0].0.body()).unwrap();
    assert_eq!(cap_body["distinct_id"], "user_42");
    let batch_body: Value = serde_json::from_slice(recorded[1].0.body()).unwrap();
    assert_eq!(batch_body["batch"][0]["distinct_id"], "user_42");
    let id_body: Value = serde_json::from_slice(recorded[2].0.body()).unwrap();
    assert_eq!(id_body["distinct_id"], "user_42");
    let decide_body: Value = serde_json::from_slice(recorded[3].0.body()).unwrap();
    assert_eq!(decide_body["distinct_id"], "user_42");
    let exc_body: Value = serde_json::from_slice(recorded[4].0.body()).unwrap();
    assert_eq!(exc_body["distinct_id"], "user_42");
    assert_eq!(exc_body["properties"]["$exception_type"], "RealType");
    assert_eq!(exc_body["properties"]["$exception_message"], "RealMsg");
    assert!(exc_body["properties"]["$exception_list"].is_array());
    assert_eq!(exc_body["properties"]["route"], "/checkout");

    // 4. `CaptureEvent::group()` normalizes incompatible pre-existing `$groups` values.
    let ev_null = CaptureEvent::new("checkout", "u1")
        .prop("$groups", Value::Null)
        .group("workspace", "ws_7");
    assert_eq!(ev_null.properties["$groups"], json!({ "workspace": "ws_7" }));

    let ev_existing = CaptureEvent::new("checkout", "u1")
        .group("org", "org_1")
        .group("workspace", "ws_7");
    assert_eq!(
        ev_existing.properties["$groups"],
        json!({ "org": "org_1", "workspace": "ws_7" })
    );

    let _ = http;
    Ok(())
}
