//! Public test credentials, never compiled into the production library.
use rsa::{pkcs8::DecodePrivateKey, RsaPrivateKey};
use std::sync::OnceLock;

/// Reuse distinct RSA identities without repeating expensive prime generation.
/// Certificates are still built per scenario, preserving their extensions and
/// clock-relative validity. Index 0/1/2 identifies different public test keys.
pub(crate) fn rsa_key(index: usize) -> RsaPrivateKey {
    static KEYS: OnceLock<[RsaPrivateKey; 3]> = OnceLock::new();
    KEYS.get_or_init(|| {
        [
            include_str!("../tests/fixtures/rsa/test-0.pem"),
            include_str!("../tests/fixtures/rsa/test-1.pem"),
            include_str!("../tests/fixtures/rsa/test-2.pem"),
        ]
        .map(|pem| RsaPrivateKey::from_pkcs8_pem(pem).unwrap())
    })[index]
        .clone()
}
