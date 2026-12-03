# Public test credentials

These private keys are PUBLIC TEST FIXTURES. Never use them in production.
Copied from Bergshamra `9fcc0c1e1cc0145fb0b8cf417aaa694a635f212c`, `test-data/keys/{ml-dsa,slh-dsa}`,
which vendors the xmlsec interoperability corpus. Certificates are issued by
its classical test CA. PKCS#12 password: `secret123` (see upstream scripts).

Reproduce the corpus with the pinned Bergshamra checkout and its
`test-data/keys/scripts/create-ml-dsa-*.sh` and
`create-slh-dsa-sha2-*.sh` scripts, from `test-data/keys`, using OpenSSL 3.5+
with ML-DSA and SLH-DSA support. Random generation produces new keys;
the hashes below identify these exact committed fixtures. Routine tests use
only these files and do not require OpenSSL or sibling checkouts.

acb115f8e414ad104df7b74270bdec6114d2416e76ac2c6898ea03ed0e0f5fb1  ml-dsa-44-cert.der
13ecb0ad37effaf5feb69166f4bbb0947cab0345e13c81b97fad67bfeaeabc26  ml-dsa-44-key.der
099df28867c014360bbca82f03339ea0c0169057c0025a94d19bd4af986c5ce2  ml-dsa-44-key.pem
fb2cadcf5cc2f31da54ea6f75b6c383f0ea0b76f22aaf75364c0105aa0841e9d  ml-dsa-44-pubkey.der
a2125bb521e24031f1178dfc66fd78c9b1193201cf9102474d206430a5349b87  ml-dsa-44-pubkey.pem
050ff9d09b247e5b98a088753b71ff346fd73d908145933802f1375210f812a7  ml-dsa-65-cert.der
c48f3a9c70f7a7c0d8a905792733afb31637b40f68dcf524bebc54c5a5d4c6d0  ml-dsa-65-key.der
7a127c00b9a95bae81997594bce4a7fb1c3811f5be078efb0da3ce51ef398ff0  ml-dsa-65-key.pem
fba7c3e31770fbcf0312b4ae8fca7db6c684289c1e2ab2475dbbfc7c10d2cbd2  ml-dsa-65-pubkey.der
57a247174b3ed3d54c78261b0f4486e62b4d28349341dce2b14d47ae130fb08c  ml-dsa-65-pubkey.pem
054452cc65c1b1b8b3f605aed2aa49d0f96c05f2e0054cbf3d7a98c96faef991  ml-dsa-87-cert.der
c77ccc1c42c693abd1081c38d11ed2484398bbb3775999f7147a538c2c556e09  ml-dsa-87-key.der
50c88dc1de0c86279bf3bad5766bdc936ace36f205987b799fcb195f0f5451af  ml-dsa-87-key.pem
1d61057250f4aaa1e7cda37930c78744d93b289d10645b72c94f760b727b1381  ml-dsa-87-pubkey.der
5c06d831c36fe140d7169106a013352ebaebd63b86f596d66fe8a7331ce54b6e  ml-dsa-87-pubkey.pem
dab93a33e967d8d4d7e40809819d9b3cf00c6348fa39c55fcc9f0aaa7e0613c4  slh-dsa-sha2-128f-cert.der
e2f4f02f52260c9d98badccfb606a4d96349104c9bc43dd5597377418d8344f7  slh-dsa-sha2-128f-key.der
47c3ab3573fcfa6d49bd0e572e2f4e92d355ee9c3dd523452d1bbdfe6340defb  slh-dsa-sha2-128f-key.pem
d3ec1b7601a3e117958ff2dbbed7ec216e06dcbd8407f06652ac6f57e6aafa1a  slh-dsa-sha2-128f-pubkey.der
db89d1dd867ce842bd5cedf7a85fd72cff4fb1809567ad47c39d04dd7903b780  slh-dsa-sha2-128f-pubkey.pem
1b3894cea51d08d281ab60b786c54ccf73324359fef5768c8bfb7bd85326cb4d  slh-dsa-sha2-128s-cert.der
fb7ffbfea387d89e45249bf5a41625773335c6a1ada76c629115f72c1f7174c6  slh-dsa-sha2-128s-key.der
c3a3e572cad01177e8ea843a6364746603cce0526a22480aa654e2b6418a5acc  slh-dsa-sha2-128s-key.pem
315eb0510df40c6c65c2bdd52b4a4e088bf87f6b562c31740f26c46d86c4f9be  slh-dsa-sha2-128s-pubkey.der
85cf15d28ad0b65166d4bea259e4c5ba7cfc2af23cc391289950cc22b83b701f  slh-dsa-sha2-128s-pubkey.pem
665b4eb4a1122298050d802a2a4875ef783bf64ae6bee37d97937320fb4f7281  slh-dsa-sha2-192f-cert.der
2478157c2f2add0f095b3ad99077af7a3e5b3861e65aa09aacf3b14bd032d313  slh-dsa-sha2-192f-key.der
8f0bbe54faa9118a85ec6a32f26a842c0d7af19c294a248396d000485c786499  slh-dsa-sha2-192f-key.pem
1cfb96a459b8148a0c17db55d6cac3f029d8675c7e273bfb191abbcff538fa57  slh-dsa-sha2-192f-pubkey.der
cdbf72449fc6dde3918a001f7db2b9072376ef8dbc590c26a40eae432a01f8c6  slh-dsa-sha2-192f-pubkey.pem
2a987c365f5db5a94ac250cf4a908503c95921f1331a51023352627801cf69ec  slh-dsa-sha2-192s-cert.der
fa72bef741bf892d4a4b7e4d74a772ded62204ba29650a47f966b9572ebbd49b  slh-dsa-sha2-192s-key.der
e8122a6e78bdef0f1a7c6d705bbf0a1dd0341c8b95e8d3a93315fad4aec437de  slh-dsa-sha2-192s-key.pem
9c4f3aaf420f5b795c30a307cf92247491fd95b9aa3b64e6d2a9b3cc4d0274b6  slh-dsa-sha2-192s-pubkey.der
f80c56213acca8343ab2a80cae466c4e0ead4239326a0c0a3b9cba13e488ca6c  slh-dsa-sha2-192s-pubkey.pem
323a1177d55b54a927f327c696eacca822ac90d70e69e38bd3e2d6a1fcf8ea3a  slh-dsa-sha2-256f-cert.der
c676da867ce146e5c89f0cb325ea3814deb5e5a3b7d9cea212fc0d5efa0dad2a  slh-dsa-sha2-256f-key.der
75104d58d29cd1dd341f8ce3353a5034cc2f05d9842cf7bda8131b25fc1187f5  slh-dsa-sha2-256f-key.pem
674a641d98e200e0bdfa0c35f07755dbb4694e490e651bea92b12d07de1e1b4c  slh-dsa-sha2-256f-pubkey.der
ab70853192e8346cbf6f0f5a147313a00dab600ecb11afab0cdf3e8847938a3a  slh-dsa-sha2-256f-pubkey.pem
6f984994d7c6e193f601dc78aaa2c546c8b98c2ded207fe4284352a0d4997455  slh-dsa-sha2-256s-cert.der
6eb6f946054a1fef28561d71150f1828316d9a8dadd7dc39ec65620c5dd39200  slh-dsa-sha2-256s-key.der
2479f1ebf14ffd0aabc6f049b29231cf87bbfbbe4a6f078305d04fc6ee6d0c65  slh-dsa-sha2-256s-key.pem
2c94a32f2b5e9465a2b3df7b9d1d045515e998f73b2c8a36447aa340b6a3a888  slh-dsa-sha2-256s-pubkey.der
f58e8f1bff30da1754a8a0b45e3a29a844a20687ebba62b8c7ee681531e78d22  slh-dsa-sha2-256s-pubkey.pem

## Generated verification corpus

`generated/` contains root, intermediate, leaf, non-CA intermediate and revoked
CRL fixtures for each of the nine parameter sets, plus a P-256 root and an
ML-DSA-44 intermediate for the mixed-chain test. They are generated from the
public keys above with Kryptering 0.7.1 by `tests/generate_pqc_fixtures.rs`.
The mixed-chain root uses a new public test identity at generation time; its
private key is not retained.

Routine `tests/pqc.rs` tests load these DER files and verify their signatures.
Each parameter set has its own test, allowing libtest to run them concurrently.
Tests still check untrusted and expired chains, tampered signatures, prohibited
parameters, mismatched key algorithms, non-CA intermediates, CRL revocation,
and the mixed classical/PQ chain. The non-CA fixture's signature is verified
before asserting that chain validation rejects it. The focused ML-DSA-44
parameter regression tests still sign their deliberately malformed structures
at runtime; those signatures are cheap and keep the negative cases explicit.

Certificate validity is fixed at 2026-01-01 through 2036-01-01. Verification
uses 2026-12-03, and the expiration case uses 2040-01-01. CRLs cover
2026-12-01 through 2027-01-01. Tests do not depend on today's date.

Regenerate from the repository root (signing is deliberately opt-in and uses
release mode, with an 8 MiB stack per parallel algorithm worker):

```sh
cargo test --locked --release --no-default-features \
  --features rustcrypto,post-quantum --test generate_pqc_fixtures \
  -- --ignored --nocapture
(cd tests/fixtures/pqc/generated && sha256sum *.der > SHA256SUMS)
cargo test --locked --features post-quantum --test pqc
```

Randomized signatures and the mixed-chain root can change on regeneration.
`generated/SHA256SUMS` identifies the committed artifacts; verify it with
`sha256sum -c SHA256SUMS` from that directory. The generator is ignored during
normal tests, so CI never rewrites fixtures or repeats SLH-DSA signing.
