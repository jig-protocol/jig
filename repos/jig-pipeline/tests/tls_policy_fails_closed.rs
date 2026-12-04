//! A test binary of its own: it installs a process-wide TLS default, which
//! must not leak into any other test.

/// A process default installed before the policy, one that allows classical
/// key exchange, is refused rather than kept.
#[test]
fn a_classical_default_installed_first_is_refused() {
    rustls::crypto::CryptoProvider::install_default(rustls::crypto::aws_lc_rs::default_provider())
        .expect("the first default in this process");
    let refused = std::panic::catch_unwind(jig_pipeline::tls_policy::install_default_provider);
    let message = refused.expect_err("a classical default must be refused");
    let message = message
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| message.downcast_ref::<&str>().copied())
        .unwrap_or_default();
    assert!(
        message.contains("outside the post-quantum policy"),
        "{message}"
    );
    assert!(message.contains("X25519"), "{message}");
}
