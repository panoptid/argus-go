# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-20

First public release of `github.com/panoptid/argus-go`.

### Added

- `Client` for `POST /v1/evaluate`, `POST /v1/events`, `GET /v1/netintel/{ip}` and
  `GET /lookup/{ip}`, with typed inputs and results. Go 1.22 or newer, standard
  library only.
- Fail-open contract: evaluations and outcome reports never return a Go error, never
  panic and never outlast their timeout or the caller's context. The cause is available
  in `Decision.FailOpenReason` and `Decision.Err`.
- Local HMAC-SHA256 hashing of phone numbers, account ids and device ids
  (`EntityHasher`) with published golden vectors.
- Phone normalizer without dependencies: international and `00` prefixes, national
  trunk prefixes, and the digits of Arabic, Persian, Devanagari, Bengali, Thai, Lao,
  Myanmar, Khmer and full-width keyboards. `WithPhoneNormalizer` plugs in another one.
- `CountryISOFromPhonePrefix`, identical to the resolution on the Argus server.
- Circuit breaker shared by evaluations, outcome reports and `NetIntel`, with a single
  half-open probe per process. It opens immediately, with an error record, on 401, 403
  and 404, and honours `Retry-After` on 429. `WithBreakerStore` shares its state
  between processes.
- `RecordOutcomeAsync` and `Shutdown` for outcome reports off the request path.
- Keep-alive HTTP/2 transport that replaces dead connections and keeps a connection
  whose handshake finished too late for the request that started it.
- `argus-doctor` command: latency of cold and pooled connections with a timeout
  recommendation, API key check, HMAC test vectors and clock skew check.

### Security

- HTTPS is mandatory except for loopback addresses, TLS 1.2 is the minimum and
  redirects are never followed.
- Secrets are masked when a `Config` is printed, logged or encoded as JSON. Log
  records contain no secret, phone number, account id, device id or response body.
- IP addresses are validated before they are placed in a URL. Unsafe or over-long
  `Idempotency-Key` and `event_id` values are replaced by their SHA-256.

[1.0.0]: https://github.com/panoptid/argus-go/releases/tag/v1.0.0
