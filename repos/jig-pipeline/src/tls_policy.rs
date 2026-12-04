//! The TLS key exchange policy every jig binary runs under: post-quantum only.
//!
//! A connection to or from a jig endpoint (server, nameserver, federation
//! peer) negotiates `X25519MLKEM768` or `MLKEM768`, or fails ([`pq_provider`]).
//! The same provider is the process default ([`install_default_provider`]),
//! so a TLS client built with no config of its own, reqwest's or
//! tungstenite's, is held to it too. A third-party endpoint that carries no
//! secret may take [`fallback_provider`] instead, marked `FALLBACK` where it
//! is used.

use std::sync::Arc;

use rustls::crypto::{CryptoProvider, SupportedKxGroup};

/// The key exchange groups a connection to a jig endpoint offers and takes:
/// X25519MLKEM768 (the ML-KEM-768 hybrid) first, then ML-KEM-768 alone. A
/// peer that offers neither fails the handshake rather than falling back to
/// a classical group.
pub static PQ_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
    rustls::crypto::aws_lc_rs::kx_group::MLKEM768,
];

/// aws-lc-rs, with [`PQ_KX_GROUPS`] only.
pub fn pq_provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: PQ_KX_GROUPS.to_vec(),
        ..rustls::crypto::aws_lc_rs::default_provider()
    })
}

/// aws-lc-rs's default: post-quantum preferred, a classical group taken when
/// the peer offers no other. Only for a third-party endpoint, each use marked
/// `FALLBACK` with its reason.
pub fn fallback_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// This policy's name, in every binary that installs it: a build whose `jig`
/// lacks it negotiates classical key exchange and is served only a jig
/// server's public routes (`scripts/upgrade-path.sh` looks for it).
pub const POLICY: &str = "jig-tls-pq-kx-v1";

/// Make [`pq_provider`] the process default, once. reqwest and tungstenite
/// read the default when given no config of their own, and reqwest panics
/// without one.
///
/// Fails closed: when another default was installed first, it panics unless
/// that default too offers only [`PQ_KX_GROUPS`]. A client built from it
/// would otherwise take whatever groups it allows, classical ones included.
pub fn install_default_provider() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        // Err only when another default is already installed; checked below.
        let _ = CryptoProvider::install_default(Arc::unwrap_or_clone(pq_provider()));
    });
    let default = CryptoProvider::get_default()
        .expect("a process default is installed once install_default runs");
    let classical = outside_policy(default);
    assert!(
        classical.is_empty(),
        "{POLICY}: the process TLS provider offers key exchange groups outside the \
         post-quantum policy ({classical:?}): something installed a default before \
         jig_pipeline::tls_policy::install_default_provider ran"
    );
}

/// The key exchange groups `provider` offers outside [`PQ_KX_GROUPS`]:
/// empty when it holds to the policy.
pub fn outside_policy(provider: &CryptoProvider) -> Vec<rustls::NamedGroup> {
    provider
        .kx_groups
        .iter()
        .map(|g| g.name())
        .filter(|name| !PQ_KX_GROUPS.iter().any(|pq| pq.name() == *name))
        .collect()
}

/// A reqwest client builder under this policy: the one way this workspace
/// starts an HTTP client (clippy's `disallowed-methods` refuses the others).
/// Its own TLS config, when it builds one, is post-quantum only; a caller
/// that passes `use_preconfigured_tls` decides for itself.
#[allow(clippy::disallowed_methods)]
pub fn http_client_builder() -> reqwest::ClientBuilder {
    install_default_provider();
    reqwest::Client::builder()
}

/// [`http_client_builder`], built.
pub fn http_client() -> reqwest::Client {
    http_client_builder()
        .build()
        .expect("reqwest client construction")
}

/// The key exchange groups a jig server or nameserver takes, in its order
/// of preference: [`PQ_KX_GROUPS`] first, then X25519 and P-256 for a client
/// that offers no post-quantum group. Such a client completes its handshake
/// and is served only the public routes ([`admit`]); a jig client offers
/// [`PQ_KX_GROUPS`] alone, so it never lands on the classical ones.
pub static SERVER_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
    rustls::crypto::aws_lc_rs::kx_group::MLKEM768,
    rustls::crypto::aws_lc_rs::kx_group::X25519,
    rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
];

/// aws-lc-rs, with [`SERVER_KX_GROUPS`]: what a jig server or nameserver
/// serves TLS with.
pub fn server_provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: SERVER_KX_GROUPS.to_vec(),
        ..rustls::crypto::aws_lc_rs::default_provider()
    })
}

/// The key exchange group a connection's TLS negotiated, carried in the
/// extensions of each request on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyExchange {
    pub group: rustls::NamedGroup,
}

impl KeyExchange {
    /// Whether `group` is one of [`PQ_KX_GROUPS`].
    pub fn post_quantum(&self) -> bool {
        PQ_KX_GROUPS.iter().any(|pq| pq.name() == self.group)
    }
}

/// Marks a request whose connection began with a PROXY protocol header:
/// another host relayed it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ViaProxyProtocol;

/// What a listener that does not terminate TLS itself may assume of a
/// request with no [`KeyExchange`]: the operator's settings, `[server]
/// tls_terminated_upstream` and `[server] plaintext`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Unterminated {
    /// `tls_terminated_upstream = "post-quantum"`: a terminator in front of
    /// this listener negotiated post-quantum key exchange for every request.
    pub post_quantum_upstream: bool,
    /// `plaintext = "loopback-only"`: nothing terminates TLS in front of
    /// this listener, which listens on loopback only.
    pub loopback_only: bool,
}

/// The JSON code of a refusal from [`admit`].
pub const POST_QUANTUM_REQUIRED: &str = "POST_QUANTUM_REQUIRED";

/// Whether a request is served: one over post-quantum key exchange always,
/// one on a route in `public` always. Anything else only when the listener
/// does not terminate TLS and its operator says the request did not cross a
/// classical TLS hop ([`Unterminated`]). `Err` says why not.
///
/// `forwarded` is whether the request carries `Forwarded` or `X-Forwarded-*`
/// headers, or came with a PROXY protocol header: a proxy relayed it, so a
/// `loopback-only` listener does not take it.
pub fn admit(
    key_exchange: Option<KeyExchange>,
    unterminated: Unterminated,
    forwarded: bool,
    public: bool,
) -> Result<(), String> {
    if public {
        return Ok(());
    }
    let groups = || {
        PQ_KX_GROUPS
            .iter()
            .map(|g| format!("{:?}", g.name()))
            .collect::<Vec<_>>()
            .join(" or ")
    };
    match key_exchange {
        Some(kx) if kx.post_quantum() => Ok(()),
        Some(kx) => Err(format!(
            "this connection's TLS key exchange is {:?}, which is not post-quantum; this \
             server serves only its public routes over it. Connect with {}",
            kx.group,
            groups()
        )),
        None if unterminated.post_quantum_upstream => Ok(()),
        None if unterminated.loopback_only && !forwarded => Ok(()),
        None if unterminated.loopback_only => Err(
            "this request came through a proxy to a listener set `[server] plaintext = \
             \"loopback-only\"`, which says nothing terminates TLS in front of it. A \
             terminator that requires post-quantum key exchange is declared with `[server] \
             tls_terminated_upstream = \"post-quantum\"`"
                .to_string(),
        ),
        None => Err(format!(
            "this request did not come over TLS this server terminated, and nothing says it \
             crossed a post-quantum TLS hop: `[server] tls_terminated_upstream = \
             \"post-quantum\"` declares a terminator that requires {}, and `[server] \
             plaintext = \"loopback-only\"` a listener with none in front",
            groups()
        )),
    }
}

/// Whether `headers` say a proxy relayed the request: `Forwarded`, or any
/// `X-Forwarded-*`.
pub fn forwarded_headers(headers: &reqwest::header::HeaderMap) -> bool {
    headers
        .keys()
        .any(|name| name == "forwarded" || name.as_str().starts_with("x-forwarded-"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admit_serves_post_quantum_and_public_routes_and_holds_the_rest() {
        let pq = Some(KeyExchange {
            group: rustls::NamedGroup::X25519MLKEM768,
        });
        let classical = Some(KeyExchange {
            group: rustls::NamedGroup::X25519,
        });
        let none = Unterminated::default();
        let upstream = Unterminated {
            post_quantum_upstream: true,
            ..Unterminated::default()
        };
        let loopback = Unterminated {
            loopback_only: true,
            ..Unterminated::default()
        };
        assert!(admit(pq, none, false, false).is_ok());
        assert!(admit(classical, none, false, true).is_ok());
        let refused = admit(classical, upstream, false, false).unwrap_err();
        assert!(refused.contains("X25519"), "{refused}");
        // No TLS here: refused unless the operator says what is in front.
        assert!(admit(None, none, false, false).is_err());
        assert!(admit(None, none, false, true).is_ok());
        assert!(admit(None, upstream, true, false).is_ok());
        assert!(admit(None, loopback, false, false).is_ok());
        let proxied = admit(None, loopback, true, false).unwrap_err();
        assert!(proxied.contains("tls_terminated_upstream"), "{proxied}");
    }

    #[test]
    fn forwarding_headers_are_seen() {
        let mut headers = reqwest::header::HeaderMap::new();
        assert!(!forwarded_headers(&headers));
        headers.insert("x-request-id", "1".parse().unwrap());
        assert!(!forwarded_headers(&headers));
        headers.insert("x-forwarded-proto", "https".parse().unwrap());
        assert!(forwarded_headers(&headers));
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert("forwarded", "for=192.0.2.1".parse().unwrap());
        assert!(forwarded_headers(&headers));
    }

    #[test]
    fn the_process_default_is_post_quantum_only() {
        install_default_provider();
        let default = CryptoProvider::get_default().expect("installed");
        let names: Vec<_> = default.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            names,
            [
                rustls::NamedGroup::X25519MLKEM768,
                rustls::NamedGroup::MLKEM768
            ]
        );
    }
}
