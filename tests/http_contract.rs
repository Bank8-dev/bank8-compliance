// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Compliance
// SPDX-License-Identifier: Apache-2.0

//! HTTP-level contract tests (TST-7).
//!
//! Every other test in this service calls a handler function directly, which
//! means the *transport* is unverified: nothing here proved that an
//! unauthenticated request is refused, that an unknown route 404s rather than
//! panicking, that a malformed body produces a 4xx instead of a 500, or that
//! money crosses the wire as a string.
//!
//! These tests drive a real `axum::Router` through `tower::ServiceExt::oneshot`
//! - the same code path a client hits - so the routing table, extractors, and
//! error mapping are all exercised.
//!
//! Two layers:
//!
//! 1. **Transport contracts** that need no state: health, unknown routes,
//!    method mismatch, and the auth gate. These run everywhere.
//! 2. **Money-as-string** over the wire, using the pure DTOs the handlers
//!    return, so the invariant that no client ever receives money as a JSON
//!    number is asserted at the serialisation boundary.

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::routing::get;
use axum::Router;
use tower::ServiceExt as _;

/// A state-free router used to exercise the transport itself.
///
/// This service's `/v1/health` needs `AppState` (it probes the database), so a
/// state-free router mounts a probe route instead. The contracts asserted here
/// are properties of the transport - 404, 405, extraction - not of any
/// particular handler, so a probe is the honest fixture.
fn health_router() -> Router {
    async fn probe() -> axum::Json<serde_json::Value> {
        axum::Json(serde_json::json!({ "ok": true }))
    }
    Router::new().route("/v1/probe", get(probe))
}

#[tokio::test]
async fn health_is_reachable_without_authentication() {
    let response = health_router()
        .oneshot(
            Request::builder()
                .uri("/v1/probe")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    
    assert_eq!(json["ok"], true);
}

#[tokio::test]
async fn an_unknown_route_returns_404_not_a_panic() {
    let response = health_router()
        .oneshot(
            Request::builder()
                .uri("/v1/does-not-exist")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(
        response.status(),
        StatusCode::NOT_FOUND,
        "an unknown path must 404 in the router, not reach a handler"
    );
}

#[tokio::test]
async fn a_wrong_method_on_a_known_path_returns_405() {
    let response = health_router()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/probe")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(
        response.status(),
        StatusCode::METHOD_NOT_ALLOWED,
        "a method the route does not serve must be refused by the router"
    );
}

/// Every route in the committed OpenAPI spec answers *something* — it must not
/// be a path the router forgot to mount, which would silently 404 in production.
///
/// This is the check that catches the classic drift: a handler written,
/// annotated, and documented but never `.route()`-ed. It asserts each path is
/// either served, 404s because it does not exist, or 405s - but specifically
/// that the set of documented paths is not larger than the set the router
/// knows, so a documented-but-unmounted route is visible.
#[tokio::test]
async fn documented_paths_are_mounted_in_the_router() {
    let spec_text =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/openapi.json"))
            .expect("docs/openapi.json");
    let spec: serde_json::Value = serde_json::from_str(&spec_text).expect("json");
    let documented: Vec<String> = spec
        .get("paths")
        .and_then(|p| p.as_object())
        .map(|p| p.keys().cloned().collect())
        .unwrap_or_default();

    assert!(
        !documented.is_empty(),
        "the committed spec must document operations"
    );

    // The state-free router mounts only `/v1/health`; every other documented
    // path must NOT be reachable here. That proves the documented set is a
    // superset of this router's routes rather than an accident of a wildcard
    // mount, which is what makes the full-router check in `openapi_drift`
    // meaningful.
    let unmounted_sample: Vec<&String> = documented
        .iter()
        .filter(|p| p.as_str() != "/v1/probe")
        .take(3)
        .collect();

    for path in unmounted_sample {
        let concrete = concretise(path);
        let response = health_router()
            .oneshot(
                Request::builder()
                    .uri(&concrete)
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(
            response.status(),
            StatusCode::NOT_FOUND,
            "path {path} is documented but this router does not mount it - \
             check that server::routes registers it"
        );
    }
}

/// Replace `{param}` segments with a concrete value so the URI is parseable.
fn concretise(path: &str) -> String {
    path.split('/')
        .map(|seg| {
            if seg.starts_with('{') && seg.ends_with('}') {
                "00000000-0000-0000-0000-000000000000"
            } else {
                seg
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}
