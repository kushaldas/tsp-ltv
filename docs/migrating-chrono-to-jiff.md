# Migrating from `chrono` to `jiff`

tsp-ltv no longer depends on `chrono` (RUSTSEC-2026-0543: `chrono` is
unmaintained). Instants are now `jiff::Timestamp` and durations
`jiff::SignedDuration`. The list of changed public items is in `CHANGELOG.md`; the
reasoning is in `docs/adr/0016-replace-chrono-with-jiff.md`. This page is for code
that reads or builds those values.

Any crate that re-exports these types (for example `ValidationStatus`) changes
with them.

## Conversions

| `chrono` | `jiff` |
|---|---|
| `chrono::DateTime<chrono::Utc>` | `jiff::Timestamp` |
| `chrono::Utc::now()` | `jiff::Timestamp::now()` |
| `chrono::Duration::seconds(n)` / `minutes(n)` / `hours(n)` | `jiff::SignedDuration::from_secs(n)` / `from_mins(n)` / `from_hours(n)` |
| `chrono::Duration::days(n)` | `jiff::SignedDuration::from_hours(24 * n)` |
| `d.num_seconds()` | `d.as_secs()` |
| `a.signed_duration_since(b)` | `a.duration_since(b)` (or `a - b`); both give a `SignedDuration` |
| `DateTime::parse_from_rfc3339(s)?.with_timezone(&Utc)` | `s.parse::<jiff::Timestamp>()?` |
| `dt.to_rfc3339()` (`...+00:00`) | `ts.to_string()` (`...Z`, with fractional digits when non-zero) |
| `dt.format("%Y%m%d%H%M%SZ")` | `ts.strftime("%Y%m%d%H%M%SZ").to_string()` |
| `dt.timestamp()` / `DateTime::from_timestamp(secs, 0)` | `ts.as_nanosecond().div_euclid(1_000_000_000)` / `Timestamp::from_second(secs)?` |

`ts.as_second()` truncates toward zero, while `chrono`'s `timestamp()` rounds down,
so they differ for an instant before 1970 that has a fractional second
(`1969-12-31T23:59:59.5Z` is `-1` in `chrono` and `0` with `as_second()`). The
division above matches `chrono`; `as_second()` is the same only when the instant is
at or after 1970, or has no fractional part.

To convert an existing `chrono` value at a boundary, go through seconds and
nanoseconds. `timestamp_nanos_opt()` is not suitable: it returns `None` for dates
outside roughly 1677 to 2262, which `Timestamp` can represent.

```rust
// chrono -> jiff
let ts = jiff::Timestamp::new(dt.timestamp(), dt.timestamp_subsec_nanos() as i32)?;
// jiff -> chrono (returns None only if chrono cannot hold the instant)
let ns = ts.as_nanosecond();
let dt = chrono::DateTime::from_timestamp(
    ns.div_euclid(1_000_000_000) as i64,
    ns.rem_euclid(1_000_000_000) as u32,
);
```

`jiff`'s `Timestamp` has no calendar accessors (`year()`, `month()`, ...). To read
them, convert first: `ts.to_zoned_datetime(jiff::tz::TimeZone::UTC)`.

## Overflow

`jiff::Timestamp` covers years -9999 to 9999, and `+` / `-` with a duration panic
when the result leaves that range; `chrono` reached much further. A parsed
`nextUpdate` or `thisUpdate` can be as late as the end of year 9999, so adding a
duration to one with `+` can panic. Use `checked_add`, which returns an error on
overflow, or clamp. The clamp must follow the sign of the duration: a negative
duration that underflows has to go to `MIN`, or a staleness check turns into a
permanent "fresh":

```rust
let limit = next_update.checked_add(skew).unwrap_or(if skew.is_negative() {
    jiff::Timestamp::MIN
} else {
    jiff::Timestamp::MAX
});
```

tsp-ltv's own freshness checks clamp this way, so a far-future `nextUpdate`
counts as fresh, as it did under `chrono`.

## Range

`Timestamp::MAX` is 9999-12-30T22:00:00.999999999Z, about 26 hours before the end
of year 9999. RFC 5280's "no
well-defined expiration" value `99991231235959Z` is past that, and
`parse_generalized_time`, `parse_utc_time` and `parse_x509_time` map exactly that
value to `Timestamp::MAX`, so it compares as far in the future, as it did under
`chrono`. Any other DER time past `Timestamp::MAX`, other out-of-range values and
a leap second (`:60`) are errors.

You need your own `jiff` dependency to build or compare these values. Use a
`jiff` 1.x release that matches the one tsp-ltv resolves, or the types will not
unify.

## Message text

Instants in `ValidationStatus`'s display and in the CRL and OCSP freshness and
responder errors are printed as RFC 3339, and durations in ISO 8601 style. For
example:

| | Before | After |
|---|---|---|
| `ValidationStatus` display | `VALID (via OCSP, checked at 2026-06-01 12:03:07 UTC)` | `VALID (via OCSP, checked at 2026-06-01T12:03:07Z)` |
| duration in a message | `max age PT86400S` | `max age PT24H` |

Code that matches on these strings needs updating.
