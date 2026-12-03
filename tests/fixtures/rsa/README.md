# Public RSA test credentials

These three RSA-2048 private keys are **public test fixtures**. Never use them
outside tests. They were generated with OpenSSL 3.0.13:

```sh
for index in 0 1 2; do
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
    -out "tests/fixtures/rsa/test-$index.pem"
done
```

`src/test_support.rs` caches the decoded keys. Tests reuse key 0 for an issuer,
key 1 for an intermediate, rollover, or decoy, and key 2 for a leaf. These keys
must remain distinct: ambiguous-issuer tests depend on equal subject names
with different public keys. Tests still create and sign their own certificates
with the required extensions and clock-relative validity; only repeated prime
generation is removed.

Generation is random, so regenerated keys will differ. `SHA256SUMS` records the
committed files; verify it from this directory with `sha256sum -c SHA256SUMS`.
