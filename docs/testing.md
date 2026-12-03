# Tests and CI

## Parallel jobs

`.github/workflows/ci.yml` first classifies changed paths. Changes limited to
root `README.md`, root `CHANGELOG.md`, and `docs/**` run only this lightweight
filter and the final `test` status. All other changes run formatting, Clippy,
provider test suites, dependency isolation, invalid-feature checks, MSRV, and
FIPS in parallel after the filter.

Pull requests compare the whole PR against its merge base; pushes compare the
before/after commits. A docs-only follow-up on a PR that also changes code
therefore still runs full CI. Renames inspect both the old and new paths, so
moving code into `docs/` cannot bypass checks. Manual runs, initial pushes,
and unavailable comparison history always run full CI.

The final `test` status retains the name used by branch protection. It accepts
skipped jobs only when change classification succeeded and confirmed a
documentation-only change. Failures, cancellations, and unexpected skips still
fail the gate. The workflow itself is not path-filtered, avoiding a required
check that stays pending on docs-only PRs.

- Test matrix: default RustCrypto, RustCrypto with PQ, document-only RustCrypto,
  and AWS-LC with AWS-LC TLS.
- Clippy matrix: default and PQ, including test and generator sources.
- Invalid-feature matrix: no document provider, two document providers, missing
  TLS provider, FIPS with RustCrypto, and FIPS with ring TLS. Each must fail with
  the expected compiler diagnostic; unrelated build failures do not pass.
- FIPS matrix: `fips_initialization` and `fips_attestation` on both x86-64 and
  ARM64. Each binary runs in a separate process/job so backend initialization
  cannot leak into the tests that require an uninitialized backend.
- Rust 1.88 remains the MSRV check. AWS-LC dependency isolation checks the normal
  dependency tree independently of test-only RSA fixture support.

Matrices use `fail-fast: false`, have no artificial parallelism cap, and have
separate cache keys. AWS-LC build dependencies and Go are installed only in
jobs that need them. GitHub account/runner concurrency limits still apply.
See [GitHub's matrix documentation](https://docs.github.com/en/actions/how-tos/write-workflows/choose-what-workflows-do/run-job-variations).

## Fixtures instead of repeated key generation

The PQ suite verifies 47 committed DER artifacts covering nine parameter sets
and a mixed P-256/ML-DSA chain. Nine separate test cases let the standard Rust
test harness run parameter sets concurrently and report failures by algorithm.
No routine chain test generates SLH-DSA signatures. See
[fixture provenance and regeneration](../tests/fixtures/pqc/README.md).
The two parameter regression tests still create correctly signed, malformed
ML-DSA-44 inputs at runtime, preserving their targeted rejection checks.

RSA tests reuse three distinct public RSA-2048 keys through a test-only cache.
They still issue certificates with scenario-specific extensions and validity
relative to the current clock. Equal-name/different-key, path-length, purpose,
legacy algorithm, and signature tests retain their distinct identities. See
[the RSA fixture instructions](../tests/fixtures/rsa/README.md).

The ignored `generate_pqc_fixtures` target is an offline maintenance tool; it
must not be enabled with `--ignored` in routine CI. It uses parallel workers
with 8 MiB stacks and release optimization for signing. Ordinary test commands
retain the unoptimized debug profile and its checks.

```sh
cargo test --locked
cargo test --locked --features post-quantum
cargo test --locked --features post-quantum --test pqc
cargo test --locked --no-default-features --features rustcrypto,legacy-algorithms
cargo test --locked --no-default-features \
  --features tsp,ltv,blocking,aws-lc,tls-aws-lc,legacy-algorithms
```

## Timing evidence (2026-12-03)

The original [GitHub job](https://github.com/kushaldas/tsp-ltv/actions/runs/47077937842/job/144153987069?pr=28)
took 11m38s, with all four provider configurations run sequentially. The
provided job log reported these test execution times (excluding compilation):

| Original GitHub suite | Time |
| --- | ---: |
| Default, 261 unit tests | 92.12 s |
| PQ-enabled, 261 unit tests | 97.66 s |
| PQ integration, 3 tests including all nine algorithms | 287.28 s |
| Document-only, 76 unit tests | 52.55 s |
| AWS-LC, 261 unit tests | 89.59 s |

Local before/after measurements below use branch `feat/pqc_more`, baseline
commit `cc02623`, Rust 1.98.0, Kryptering 0.7.1, and the unoptimized debug test
profile on an x86-64 Intel Core Ultra 7 155H environment exposing eight CPUs.
Each measurement runs one already-built test executable under `/usr/bin/time
-v`; elapsed time excludes Cargo compilation and peak RSS belongs to that
process, not the compiler or whole workflow. These are single observational
runs while other build/test work was active, not controlled benchmark medians.
They should not be used to predict exact GitHub runner times.

| Local debug workload | Before elapsed / peak RSS | After elapsed / peak RSS |
| --- | ---: | ---: |
| 261 unit tests | 130.33 s / 19,780 KiB | 2.60 s / 19,764 KiB |
| Nine PQ chains/CRLs and mixed chain (after also includes parameter regressions) | 774.79 s / 11,976 KiB | 2.75 s / 14,612 KiB |

PQ user CPU time fell from 595.29 s to 8.50 s; the unit suite fell from
535.86 s to 10.34 s. The extra PQ peak RSS is consistent with running separate
cases concurrently; this change targets execution time, not memory usage.

The baseline PQ command exercises all nine algorithm chains/CRLs and the
mixed chain in one test; the updated command runs all twelve integration tests,
including those same scenarios and the two parameter regressions. The unit
comparison executes the same 261 tests. The generated PQ DER corpus contains
47 files (868,859 bytes); checksums are recorded alongside the fixtures.

Exact local commands (executable hashes change when Cargo rebuilds):

```sh
# Baseline binaries built from cc02623 before the fixture changes.
/usr/bin/time -v target/debug/deps/tsp_ltv-30a4d59341047cd4
/usr/bin/time -v target/debug/deps/pqc-d2e2426fcd3035fd \
  nine_pure_certificate_chains_and_crls --exact --nocapture

# Updated binaries; compilation performed before timing.
/usr/bin/time -v target/debug/deps/tsp_ltv-f72208b596f69294
/usr/bin/time -v target/debug/deps/pqc-469adda2b8ddb9ab
```

For a new measurement, obtain the executable path from `cargo test --locked
--features post-quantum --lib --no-run --message-format=json` or the equivalent
`--test pqc` command, then time that executable directly. Cargo's test-target
and test-thread behavior is documented in the [Cargo test reference](https://doc.rust-lang.org/cargo/commands/cargo-test.html).
