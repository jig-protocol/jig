//! The post-quantum gate, as jig-server's `pq_gate` (transports.md,
//! "Post-Quantum Key Exchange Only"): a connection whose TLS key exchange is
//! classical, or a request with no TLS this nameserver terminated and nothing
//! said of what is in front, is served only [`public`] routes. Every other
//! request gets `403 POST_QUANTUM_REQUIRED`.

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use jig_client::tls::{KeyExchange, POST_QUANTUM_REQUIRED, Unterminated};

/// Routes served whatever the key exchange: liveness, the nameserver's public
/// identity, and its unauthenticated counters.
pub fn public(method: &Method, path: &str) -> bool {
    matches!(
        (method, path),
        (&Method::GET, "/v1/health")
            | (&Method::GET, "/.well-known/jig-ns")
            | (&Method::GET, "/metrics")
    )
}

#[derive(Clone, Copy)]
struct Gate {
    unterminated: Unterminated,
    /// `[network] trust_proxy`: a proxy relays every request.
    behind_proxy: bool,
}

/// `router` behind the gate, under `network`'s settings.
pub fn layer(router: Router, network: &crate::config::NetworkConfig) -> Router {
    let gate_state = Gate {
        unterminated: network.unterminated(),
        behind_proxy: network.trust_proxy,
    };
    router.layer(axum::middleware::from_fn_with_state(gate_state, gate))
}

async fn gate(State(gate): State<Gate>, req: Request, next: Next) -> Response {
    let key_exchange = req.extensions().get::<KeyExchange>().copied();
    let forwarded = gate.behind_proxy || jig_client::tls::forwarded_headers(req.headers());
    let public = public(req.method(), req.uri().path());
    match jig_client::tls::admit(key_exchange, gate.unterminated, forwarded, public) {
        Ok(()) => next.run(req).await,
        Err(message) => (
            StatusCode::FORBIDDEN,
            axum::Json(serde_json::json!({ "code": POST_QUANTUM_REQUIRED, "message": message })),
        )
            .into_response(),
    }
}
