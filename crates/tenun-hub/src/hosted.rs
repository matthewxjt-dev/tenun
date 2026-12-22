//! Settings and the origin check for running hub copies as serverless
//! functions. This repository has no such deployment; the tests use it.
//!
//! Hosted hubs run as many short-lived copies behind CloudFront, on a shared
//! store. Differences from a self-hosted hub:
//! live events by polling, requests and replies sized for the Lambda payload
//! limit (staged uploads for larger pushes), token revocation within
//! [`crate::store::TOKEN_CACHE_S`] seconds, rate limits per copy.

use std::sync::Arc;

use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};

use crate::api::Config;
use crate::store::TokenBackend;

/// Header CloudFront adds to every request it forwards to the function URL.
pub const ORIGIN_HEADER: &str = "x-tenun-origin";

/// Where the CDN puts the client's `Authorization` header. CloudFront signs
/// requests to the function URL (origin access control, `AWS_IAM` auth), and
/// that signature takes the `Authorization` header, so a CloudFront Function
/// moves the client's bearer token here first.
pub const CLIENT_AUTH_HEADER: &str = "x-tenun-authorization";

/// Largest push request body (raw; base64 in the Lambda event adds a third,
/// under the 6 MB invocation limit).
pub const MAX_PUSH_BODY: usize = 4 << 20;
/// What clients should aim for per push request.
pub const PUSH_BATCH: usize = 3 << 20;
/// Largest pull reply (the rest follows in later replies).
pub const MAX_PULL_REPLY: usize = 3 << 20;

/// Server settings of a hosted hub: auth always on, Lambda-sized bodies,
/// polling, staged pushes.
pub fn config(tokens: Arc<dyn TokenBackend>) -> Config {
    Config {
        auth: Some(tokens),
        max_sync_body: MAX_PUSH_BODY,
        max_pull_reply: MAX_PULL_REPLY,
        poll_only: true,
        staged: true,
        ..Config::default()
    }
}

/// Refuse requests that did not come through the CDN (the function URL is
/// public; CloudFront adds the secret header, which callers never see).
pub fn require_origin(app: Router, secret: String) -> Router {
    let secret = Arc::new(blake3::hash(secret.as_bytes()));
    app.layer(middleware::from_fn_with_state(secret, check_origin))
}

async fn check_origin(
    State(secret): State<Arc<blake3::Hash>>,
    mut req: Request<Body>,
    next: Next,
) -> Response {
    // blake3::Hash compares in constant time.
    let ok = req
        .headers()
        .get(ORIGIN_HEADER)
        .is_some_and(|v| blake3::hash(v.as_bytes()) == *secret);
    if !ok {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error": "direct calls to the function are refused"})),
        )
            .into_response();
    }
    client_authorization(req.headers_mut());
    next.run(req).await
}

/// The client's bearer token back in `Authorization` (from
/// [`CLIENT_AUTH_HEADER`]); CloudFront's own SigV4 `Authorization` is never
/// taken for a token.
pub fn client_authorization(h: &mut axum::http::HeaderMap) {
    use axum::http::header::AUTHORIZATION;
    match h.remove(CLIENT_AUTH_HEADER) {
        Some(v) => {
            h.insert(AUTHORIZATION, v);
        }
        None => {
            let sigv4 = h
                .get(AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.starts_with("AWS4-"));
            if sigv4 {
                h.remove(AUTHORIZATION);
            }
        }
    }
}
