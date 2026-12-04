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
        "the process TLS provider offers key exchange groups outside the post-quantum \
         policy ({classical:?}): something installed a default before \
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

#[cfg(test)]
mod tests {
    use super::*;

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
