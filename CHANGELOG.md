# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.5.1] - 2026-12-30

### Changed

- Extracted the shared log and CLI redactor used by `Client` and `argus-doctor` into
  `internal/redact` so both stay identical with zero external dependencies.
- Clarified `README.md` other-4xx circuit breaker wording (resets the failure streak and
  closes a half-open probe when not open), aligned the `< 10 ms` `EventsTimeout` table
  entry with `argus-doctor`'s `1000 ms` (`max(1000 ms, 2 * EvalTimeout)`) floor,
  clarified `EventID` and `IdempotencyKey` unsalted SHA-256 wire-safety replacement
  GoDoc, and added a test asserting `SECURITY.md` lists the active major version.

### Fixed

- Ignored in-flight healthy responses (including half-open probes) that finish while a
  route circuit breaker is actively open locally or in a shared `BreakerStore`, so an
  in-flight `200` cannot reset the failure streak or log premature recovery before
  `OpenUntil` expires.
- Redacted per-call end-user IP tokens (canonical, percent-encoded, and raw forms) from
  `Evaluate`, `NetIntel`, and `Lookup` error messages and logs; sorted configured secrets
  longest-first; stripped ANSI escapes, non-whitespace control characters, and Unicode
  format (`Cf`) characters with two-pass masking; masked `arg_*` tokens and formatted or
  7-digit international phone numbers in linear time while preserving ISO timestamps,
  ruleset versions, UUIDs, entity hashes, IPs, ports, and durations.
- Hardened redaction across all payload sizes with single-pass span masking over
  sanitized text while preserving stripped-character phone boundaries, eliminating tail
  leaks on secrets, tokens, or phones split by ANSI escapes or control/format characters
  and discarding a pre-masking safe tail window (`max(64, longestSecret)`) when >8 KiB
  payloads are truncated; validated ISO date month (`01`–`12`) and day (`01`–`31`) ranges
  so date-shaped phone numbers are redacted while real ISO dates remain preserved.
- Redacted sensitive segments in `argus-doctor` display output (`Endpoint` / JSON
  `base_url`) while continuing to probe the raw configured endpoint URL.
- Recorded HTTP status codes on `argus-doctor` network probes and emitted `network: warn`
  instead of `ok` when all probes answer but none return HTTP `2xx` or `401`.
- Made `Client.RecordOutcomeAsync` reject blank `DecisionID` values synchronously before
  consuming an async queue slot or spawning a goroutine.
- Refused HTTP responses exceeding 1 MiB using both `Content-Length` and a `+1` byte read
  sentinel so whitespace-padded oversized JSON responses fail open with `invalid_response`
  while preserving `429` `Retry-After` and `3xx` redirect diagnostics.

## [1.5.0] - 2026-12-29

### Changed

- Updated `argus-doctor --json` output to the cross-SDK canonical **schema v2**,
  standardized across all four PanoptID SDKs (`argus-go`, `argus-ts`, `argus-php`,
  `argus-dotnet`). For `argus-go`, the change is additive on Go's existing `snake_case`
  keys (`version`, `base_url`, `ok`, `checks`, and optional `latency_ms` /
  `recommended_timeouts_ms`): it adds top-level `schema_version` (`2`) and `sdk`
  (`"argus-go"`) without renaming or removing existing fields (only consumers that
  strictly reject unknown fields are affected). Across SDKs, `latency_ms.keep_alive_p95`
  is optional where only cold connections are measured (`argus-go` always emits it when
  `latency_ms` is present).
- Aligned `SECURITY.md` with `panoptid/.github/SECURITY.md`: added
  `security@panoptid.online` alongside GitHub Security Advisories, removed the public
  issue fallback, and documented the 48-hour acknowledgement expectation.

### Added

- `argus-doctor --no-network` flag to skip network reachability, latency, API key, and
  clock checks while validating runtime, HMAC test vectors, secret hygiene, and URL
  configuration offline.
- `golangci-lint` (including `staticcheck` and `errcheck`) configuration and CI gate,
  plus canonical fail-open reason and `argus-doctor --json` schema v2 conformance tests.

### Fixed

- Resolved existing `golangci-lint` findings (`errcheck`, `staticcheck` `SA4000` and
  `QF1010`) across the client, `argus-doctor`, and test suites.

## [1.4.1] - 2026-12-27

### Fixed

- Clamped far-future `OpenUntil` deadlines returned by a shared `BreakerStore` to at
  most one hour from first observation (matching `Config.BreakerOpenDuration`'s ceiling)
  and cached the clamped deadline per route against the observed raw timestamp so
  repeated reads of a corrupt store entry do not slide the open window forward
  indefinitely.
- Relaxed the timeout in `TestRecoveryFromADeadHTTP2Connection` from `400ms` to `2s` to
  avoid timing flakes under heavy CPU load.

### Changed

- Moved the E.164 calling-prefix tables into `dial_codes.go`, documented syncing them
  from the canonical `dial_codes.json` contract fixture, added an optional
  `ARGUS_DIAL_CODES_JSON` parity test, and extended repository hygiene checks to cover
  `ARGUS_*` environment variables, Go package declarations, and Go file references.

## [1.4.0] - 2026-12-22

### Added

- `EvaluateInput.Context` (`map[string]string`) for optional universal lowercase client
  dimensions (`attributes.context`, max 16 pairs). Locally trims and ASCII-lowercases
  keys/values, drops invalid or sensitive/PII entries without logging key names, masks
  values in `String()`/`LogValue()`/`MarshalJSON()` without mutating caller maps, and
  omits empty `context`/`attributes` on the wire. Requires Argus engine `>= v3.2.0`.

## [1.3.0] - 2026-12-22

### Added

- Well-known OTP delivery channel constants on `Channel`: `ChannelTelegram`,
  `ChannelViber`, `ChannelFlashCall`, `ChannelPush`, `ChannelRCS`, `ChannelLine`,
  `ChannelZalo`, `ChannelWeChat`, and `ChannelKakaoTalk`.
- Open channel slug support on `EvaluateInput.Channel`: trims whitespace, ASCII-lowercases,
  and accepts any delivery channel matching `^[a-z][a-z0-9_-]{1,31}$` (for example
  `Channel("vk")` or `Channel("telegram-gateway")`). Invalid values are omitted from the
  request. Non-legacy channels (other than `sms`, `whatsapp`, `voice`, `email`) require
  Argus engine `>= v3.1.1` (older engines return HTTP `422` and fail open with `http_422`).

### Deprecated

- `ChannelWeb` and `ChannelMobile` are deprecated: surface channels are no longer used;
  omit `Channel` for login attempts or pass an OTP delivery channel. Both constants remain
  available and wire-compatible in `v1.x`.

## [1.2.1] - 2026-12-21

### Fixed

- Serialize `dropOutcome` logging and counter updates so `DroppedOutcomes()` advances
  only after rate-limited drop logging completes (eliminates a race under concurrent
  async drops).

### Added

- Multi-country (`MarketCountryISO`) code example in the README.

## [1.2.0] - 2026-12-21

### Added

- `EvaluateInput.MarketCountryISO` (normalized uppercase ISO 3166-1 alpha-2, strictly
  opt-in and never derived from `Config.DefaultCountryISO` or `Phone`). Setting
  `market_country_iso` requires Argus engine `>= v3.1.0`.

## [1.1.0] - 2026-12-21

### Changed

- Evaluations, outcome reports and `NetIntel` each have a circuit breaker of their own.
  A success on one route no longer clears the failures of another, so an outage of
  `/v1/evaluate` opens its breaker even while outcome reports keep succeeding. Breaker
  store keys gain a route suffix (`:evaluate`, `:events`, `:netintel`); the old keys
  simply expire.
- A 401, 403 or 404 response no longer opens the breaker at once: it takes
  `Config.BreakerMisconfigurationThreshold` consecutive ones (default 2). Each of them is
  still logged at error level.
- A 429 response keeps the breaker open for at most `Config.BreakerMaxRetryAfter`
  (default 30 s, at most 5 min) instead of up to 5 minutes.
- `DefaultPhoneNormalizer` no longer guesses a foreign calling code for digits typed
  without `+` or `00` when a default country is known. They are read with the country's
  trunk prefix, as an international number that starts with its calling code, or, for a
  country whose national numbers all have one length (NANP, Russia, Kazakhstan, India,
  Spain and ~25 others — aligned with the PHP and .NET SDKs, including NANP area and
  exchange leading-digit rules), as a national number without trunk prefix; otherwise
  they are refused. Unknown or unassigned ISO codes without a calling code (`AQ`, `ZZ`)
  are treated consistently as no default country. `(202) 555-0100` with `US` is now
  `+12025550100` instead of the Egyptian `+2025550100`, `916 123 45 67` with `RU` is
  `+79161234567` instead of an Indian number. Only digits that used to be read as a
  number of a country other than the default one are affected.
- `phone_prefix` never includes the last four digits of a number: a seven-digit number
  such as `+6831234` sends at most `+683`. When fewer than two digits would be left, no
  prefix is sent.
- An `EvaluateInput` masks its IP address when printed or logged, and its IP address and
  identifiers when encoded as JSON.

### Added

- `Client.DroppedOutcomes` counts the reports given to `RecordOutcomeAsync` that never
  reached Argus. Lost reports are logged at warning level, at most once every ten seconds.
- `RecordOutcomeAsync` sends a report a second time after a transport error while the
  circuit breaker is closed.
- `Config.BreakerMisconfigurationThreshold` and `Config.BreakerMaxRetryAfter`.

### Fixed

- A custom `BreakerStore` can no longer make a call outlast its timeout or the caller's
  deadline. Its operations run in a goroutine of their own, a call waits for them at most
  50 ms and at most a quarter of its timeout, and the wait counts against the timeout.
  A store that fails or hangs is skipped for five seconds, and every process always keeps
  its own breaker in memory, so the breaker keeps working without the store.
- The Redis example in the README honours context deadlines (`ContextTimeoutEnabled`) and
  never shortens the time to live of an open period in `AddFailure`.
- Idle connections are flushed only after a pooled connection swallowed a request within
  the SDK's own timeout, not when the caller's deadline was short, and at most once every
  five seconds while pooled connections keep answering.
- `Shutdown(nil)` waits without a limit instead of panicking. A `Clock` that panics no
  longer breaks `RecordOutcomeAsync`; the system time stands in.
- A phone number that cannot be normalized is reported at warning level, rate-limited,
  instead of at debug level.
- `argus-doctor` removes control and formatting characters from the organization name
  sent by the server, masks credentials in the transport errors it prints and compares
  latencies without integer truncation on 32-bit platforms.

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

[Unreleased]: https://github.com/panoptid/argus-go/compare/v1.5.1...HEAD
[1.5.1]: https://github.com/panoptid/argus-go/compare/v1.5.0...v1.5.1
[1.5.0]: https://github.com/panoptid/argus-go/compare/v1.4.1...v1.5.0
[1.4.1]: https://github.com/panoptid/argus-go/compare/v1.4.0...v1.4.1
[1.4.0]: https://github.com/panoptid/argus-go/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/panoptid/argus-go/compare/v1.2.1...v1.3.0
[1.2.1]: https://github.com/panoptid/argus-go/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/panoptid/argus-go/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/panoptid/argus-go/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/panoptid/argus-go/releases/tag/v1.0.0
