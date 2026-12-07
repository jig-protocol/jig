//! The post-quantum gate (transports.md, "Post-Quantum Key Exchange Only").
//!
//! The server completes a TLS handshake with a classical key exchange, so a
//! client without ML-KEM (a health check, a scraper, a webhook sender) still
//! reaches it, but serves such a connection only [`public`] routes. Every
//! other request gets `403 POST_QUANTUM_REQUIRED`. A request with no TLS this
//! server terminated is held the same way unless the operator says what is in
//! front of the listener ([`jig_client::tls::Unterminated`]).

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use jig_client::tls::{KeyExchange, POST_QUANTUM_REQUIRED, Unterminated, ViaProxyProtocol};

/// Routes served whatever the key exchange: they carry nothing post-quantum
/// key exchange would protect. Liveness, the server's public documents (its
/// well-known document and the hash-addressed ruleset it declares), its
/// unauthenticated counters, and the email provider's inbound webhook, whose
/// mail already crossed classical SMTP.
pub fn public(method: &Method, path: &str) -> bool {
    matches!(
        (method, path),
        (&Method::GET, "/healthz")
            | (&Method::GET, "/.well-known/jig")
            | (&Method::GET, "/metrics")
            | (&Method::POST, "/_bridge/email/inbound")
    ) || (method == Method::GET && ruleset_path(path))
}

/// `GET /api/v1/ruleset/{hash}` with `hash` in the shape of a CID in its
/// canonical text (multibase base32, lower case: `b[a-z2-7]+`) and nothing
/// after it. Any other path under the prefix is held by the gate rather than
/// passed on to a 404.
fn ruleset_path(path: &str) -> bool {
    let Some(hash) = path.strip_prefix("/api/v1/ruleset/") else {
        return false;
    };
    hash.strip_prefix('b').is_some_and(|rest| {
        !rest.is_empty()
            && rest
                .bytes()
                .all(|c| c.is_ascii_lowercase() || (b'2'..=b'7').contains(&c))
    })
}

/// `router` behind the gate.
pub fn layer(router: Router, unterminated: Unterminated) -> Router {
    router.layer(axum::middleware::from_fn_with_state(unterminated, gate))
}

/// What `[server] tls_terminated_upstream` and `[server] plaintext` let this
/// listener assume.
pub fn unterminated(server: &jig_config::v0_0_2_server::ServerSection) -> Unterminated {
    Unterminated {
        post_quantum_upstream: server.tls_terminated_upstream.is_some(),
        loopback_only: server.plaintext.is_some(),
    }
}

async fn gate(State(unterminated): State<Unterminated>, req: Request, next: Next) -> Response {
    let key_exchange = req.extensions().get::<KeyExchange>().copied();
    let forwarded = req.extensions().get::<ViaProxyProtocol>().is_some()
        || jig_client::tls::forwarded_headers(req.headers());
    let public = public(req.method(), req.uri().path());
    match jig_client::tls::admit(key_exchange, unterminated, forwarded, public) {
        Ok(()) => next.run(req).await,
        Err(message) => {
            tracing::debug!(
                method = %req.method(),
                path = req.uri().path(),
                "refused: {POST_QUANTUM_REQUIRED}"
            );
            crate::v0_0_2_blocks::err(StatusCode::FORBIDDEN, POST_QUANTUM_REQUIRED, message)
                .into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request as HttpRequest;
    use jig_client::tls::POST_QUANTUM_REQUIRED;
    use rustls::NamedGroup;
    use tower::ServiceExt as _;

    const CLASSICAL: KeyExchange = KeyExchange {
        group: NamedGroup::X25519,
    };
    const POST_QUANTUM: KeyExchange = KeyExchange {
        group: NamedGroup::X25519MLKEM768,
    };

    /// `path` sent through `app` as a GET on a connection that negotiated
    /// `key_exchange`: the status and body.
    async fn get(app: Router, path: &str, key_exchange: KeyExchange) -> (StatusCode, Vec<u8>) {
        let mut req = HttpRequest::get(path).body(Body::empty()).unwrap();
        req.extensions_mut().insert(key_exchange);
        let resp = app.oneshot(req).await.unwrap();
        let status = resp.status();
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, body.to_vec())
    }

    #[test]
    fn the_ruleset_route_is_public_only_in_the_shape_of_a_hash() {
        let get = Method::GET;
        assert!(public(&get, "/api/v1/ruleset/bafkreigh2akiscaildc"));
        for refused in [
            "/api/v1/ruleset/",
            "/api/v1/ruleset/b",
            "/api/v1/ruleset/Bafkrei",
            "/api/v1/ruleset/bafk0",
            "/api/v1/ruleset/bafkrei/",
            "/api/v1/ruleset/bafkrei/more",
            "/api/v1/ruleset/bafk%2Fx",
            "/api/v1/ruleset/bafkrei.json",
            "/api/v1/rulesets/bafkrei",
        ] {
            assert!(!public(&get, refused), "{refused}");
        }
        assert!(!public(&Method::POST, "/api/v1/ruleset/bafkrei"));
    }

    /// On a classical connection the declared ruleset is served as it is on a
    /// post-quantum one, byte for byte; a path under the prefix that is not
    /// in a hash's shape is refused by the gate, not passed on to a 404.
    #[tokio::test]
    async fn the_ruleset_on_a_classical_connection_is_the_declared_document_byte_for_byte() {
        let signed = crate::v0_0_2_ruleset::tests::signed_ruleset();
        let (_dir, state) = crate::v0_0_2_ruleset::tests::declaring_state(&signed);
        let url = state.ruleset.as_ref().unwrap().reference.url.clone();
        let app = layer(
            crate::v0_0_2_ruleset::build_ruleset_router(std::sync::Arc::new(state)),
            Unterminated::default(),
        );

        let (status, classical) = get(app.clone(), &url, CLASSICAL).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(classical, signed.envelope());
        let (status, post_quantum) = get(app.clone(), &url, POST_QUANTUM).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(classical, post_quantum);

        let (status, body) = get(app.clone(), &format!("{url}/x"), CLASSICAL).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(String::from_utf8_lossy(&body).contains(POST_QUANTUM_REQUIRED));
        let (status, _) = get(app, &format!("{url}/x"), POST_QUANTUM).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    /// `/healthz` and `/api/v1/channels` behind the gate under `unterminated`.
    fn app(unterminated: Unterminated) -> Router {
        let ok = || async { "ok" };
        layer(
            Router::new()
                .route("/healthz", axum::routing::get(ok))
                .route("/api/v1/channels", axum::routing::get(ok)),
            unterminated,
        )
    }

    /// `path` on a connection this server did not terminate TLS on, with
    /// `headers`: the status and the error code, if any.
    async fn plain(app: Router, path: &str, headers: &[(&str, &str)]) -> (StatusCode, String) {
        let mut req = HttpRequest::get(path);
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        let resp = app.oneshot(req.body(Body::empty()).unwrap()).await.unwrap();
        let status = resp.status();
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let code = serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v["code"].as_str().map(str::to_string))
            .unwrap_or_default();
        (status, code)
    }

    /// Plaintext with neither `tls_terminated_upstream` nor `plaintext` set
    /// (a listener on any address, a terminator the operator said nothing
    /// of): only the public routes are served.
    #[tokio::test]
    async fn plaintext_with_neither_setting_serves_only_the_public_routes() {
        let app = app(Unterminated::default());
        assert_eq!(plain(app.clone(), "/healthz", &[]).await.0, StatusCode::OK);
        assert_eq!(
            plain(app, "/api/v1/channels", &[]).await,
            (StatusCode::FORBIDDEN, POST_QUANTUM_REQUIRED.to_string())
        );
    }

    /// Under `plaintext = "loopback-only"` a request from a local client is
    /// served; one a proxy forwarded (a `Forwarded` or `X-Forwarded-*`
    /// header, or PROXY protocol) is refused on content routes, since nothing
    /// says the hop before the proxy was post-quantum.
    #[tokio::test]
    async fn loopback_only_refuses_a_forwarded_request() {
        let loopback_only = Unterminated {
            loopback_only: true,
            ..Unterminated::default()
        };
        let app = app(loopback_only);
        assert_eq!(
            plain(app.clone(), "/api/v1/channels", &[]).await.0,
            StatusCode::OK
        );
        for header in [
            ("x-forwarded-proto", "https"),
            ("x-forwarded-for", "192.0.2.7"),
            ("forwarded", "for=192.0.2.7;proto=https"),
        ] {
            assert_eq!(
                plain(app.clone(), "/api/v1/channels", &[header]).await,
                (StatusCode::FORBIDDEN, POST_QUANTUM_REQUIRED.to_string()),
                "{header:?}"
            );
            assert_eq!(
                plain(app.clone(), "/healthz", &[header]).await.0,
                StatusCode::OK
            );
        }
        let mut req = HttpRequest::get("/api/v1/channels")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut().insert(ViaProxyProtocol);
        assert_eq!(
            app.oneshot(req).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
    }

    /// Under `tls_terminated_upstream = "post-quantum"` every request is
    /// served, forwarded or not: the terminator is the post-quantum hop.
    #[tokio::test]
    async fn a_post_quantum_terminator_upstream_is_trusted() {
        let app = app(Unterminated {
            post_quantum_upstream: true,
            ..Unterminated::default()
        });
        for headers in [&[][..], &[("x-forwarded-proto", "https")][..]] {
            assert_eq!(
                plain(app.clone(), "/api/v1/channels", headers).await.0,
                StatusCode::OK
            );
        }
    }
}
