# 16. Replace `chrono` with `jiff`

Date: 2026-11-30

## Status

Accepted

## Context

`chrono` is marked unmaintained (RUSTSEC-2026-0543). There is no patched version
and no vulnerability, but `cargo audit --deny warnings` (the `audit` workflow)
fails on it, and so do the audits of crates that depend on tsp-ltv.

`chrono` is part of the public API, so removing it is a breaking change. It
appears in:

- the return types of `der_utils::parse_generalized_time`, `parse_utc_time` and
  `parse_x509_time`;
- the timestamp fields of `RevokedEntry`, `ParsedCrl`, `SingleResponse`,
  `ParsedBasicOcspResponse` and `CertStatus::Revoked`, and the `checked_at` /
  `revocation_time` fields of `ValidationStatus`;
- the `validation_time: Option<...>` parameters of the CRL, OCSP and combined
  revocation checks;
- `clock_skew` and `max_age_without_next_update` in `CrlFreshness` and
  `OcspFreshness`.

The crate only needs a UTC instant, a signed duration, a way to build an instant
from calendar fields (DER `UTCTime` / `GeneralizedTime`) and the current time. It
does not need time zones, local time or calendar arithmetic.

## Decision

Use `jiff` 1.0: `jiff::Timestamp` for instants and `jiff::SignedDuration` for
durations, with `default-features = false` and the `std` feature only. No time-zone
database is involved.

- `Timestamp` is an absolute instant with no offset or zone, which is what every
  value here is. Its `Display` is already RFC 3339 (`2026-06-01T12:03:07Z`), so
  log and error messages that interpolate an instant need no formatting helper.
- `jiff` 1.0 declares `rust-version = "1.85"`, below this crate's 1.88.
- DER time parsing builds the instant through one helper
  (`der_utils::utc_from_parts`), which rejects out-of-range months, days, hours,
  minutes and seconds, including a leap second (`:60`), as before.
  `der_utils::der_datetime_to_utc` converts a certificate validity `der::DateTime`
  directly, replacing a format-then-parse round trip in the OCSP responder
  certificate check.
- DER parsing, GeneralizedTime construction and every validity comparison are
  otherwise unchanged.
- The existing exact `=0.3.53` dev-dependency pin on `time`, which keeps
  `rcgen`'s transitive `time` on an audited release, is untouched. The shipped
  `jiff` dependency is a floating requirement (`1`): an exact pin on a library's
  normal dependency forces every consumer onto one release, and the consumer's
  lockfile is where an audited version belongs. Dev-dependencies are not passed on
  to consumers, so the dev pin costs them nothing.

## Alternatives considered

- **`time`.** Already present in this tree as a dev-dependency, so it adds no new
  crate to review, and it has an equivalent `UtcDateTime`. It was implemented as a
  parallel change and is a sound alternative. `jiff` was chosen for the reasons
  above (a dedicated instant type and an RFC 3339 `Display`) and because it is
  actively maintained by Andrew Gallant, a long-time maintainer of widely used Rust
  crates such as `regex`, and we expect it to become the common choice for these
  uses; the cost is a new dependency in every repo that moves.
- **`std::time::SystemTime` / `Duration`.** No new dependency, but no calendar
  fields, so DER time parsing and the fixed-date tests would need hand-written
  date arithmetic.
- **Keep `chrono` and ignore the advisory.** Nothing changes for consumers, but
  the warning stays and every downstream audit has to carry the same ignore.

## Consequences

- **Breaking change** for every item listed in the context; the next release must
  be a minor-version bump (pre-1.0). The CHANGELOG lists the changed types and
  `docs/migrating-chrono-to-jiff.md` gives a conversion table.
- **Year range and overflow.** `jiff::Timestamp` covers about -9999 to 9999, and
  its `+` and `-` panic on overflow, where `chrono` reached much further. A DER
  `nextUpdate` near year 9999 plus a clock-skew allowance can leave the range, and
  the CRL fetch path reads those bytes before any signature check, so a panic
  there would let a hostile CRL server crash validation. The freshness checks
  therefore add durations through `der_utils::saturating_add`, which clamps to the
  representable range. That matches `chrono`, where such a sum was simply a very
  distant instant: a far-future `nextUpdate` counts as fresh, as before.
- **Range edge.** `Timestamp::MAX` is 9999-12-30T22:00:00.999999999Z, about 26
  hours before the end of year 9999. DER allows any four-digit year, and RFC 5280
  section 4.1.2.5 uses `99991231235959Z` for a certificate with no well-defined
  expiration, which real certificates carry. Rejecting it would make such a
  responder certificate fail the validity check, so exactly that value is mapped
  to `Timestamp::MAX`, which keeps `chrono`'s behavior (a far-future instant).
  Any other time past `Timestamp::MAX` is an error and is not clamped, because
  clamping would make distinct instants equal and hide a CRL or OCSP window whose
  end precedes its start. Under `chrono` those other times were accepted; no real
  CRL or certificate uses them.
- **Message text.** Instants print as `2026-06-01T12:03:07Z` (with fractional
  digits when non-zero) instead of `2026-06-01 12:03:07 UTC`, and durations as
  `PT24H` instead of `PT86400S`. Nothing in this crate depends on that text.
- **New dependency.** `jiff` and `jiff-core` join the shipped tree on Linux. The
  platform crates `chrono` pulled in (`iana-time-zone`, `windows-*`) leave the
  lockfile.
- Downstream crates that convert these values must move to `jiff` as well, or
  convert at the boundary. Python bindings that rely on pyo3's conversions need a
  pyo3 release with `jiff` 1.0 support (announced for 0.31).
