use std::collections::BTreeMap;

use laravel::http::{Request, Response};
use laravel::http::client;
use laravel::prelude::Inject;
use laravel::testing::prelude::*;
use laravel_rust_posthog::{
    CaptureEvent, PostHogClient, PostHogConfig, PostHogServiceProvider,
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
    let ph = app.resolve::<PostHogClient>().await;
    assert!(!ph.is_active());
    assert!(!ph.client_config(Some(true)).enabled);
    ph.capture(&CaptureEvent::new("signup", "user_1")).await?;
    assert!(!ph.is_feature_enabled("new_ui", "user_1").await?);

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

    // 5. Fallback to X-Forwarded-For when CF-Connecting-IP is absent.
    app.post("/ingest/capture/")
        .header("x-forwarded-for", "203.0.113.42")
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

    // 6. Explicit crawler / bot UAs are dropped cleanly before hitting PostHog upstream!
    let count_before_bots = http.recorded().len();
    for bot_ua in [
        "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
        "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.0.0 Safari/537.36",
        "Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)",
        "curl/8.7.1",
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
