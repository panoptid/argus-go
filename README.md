# PanoptID Argus Go SDK

[![CI](https://github.com/panoptid/argus-go/actions/workflows/ci.yml/badge.svg)](https://github.com/panoptid/argus-go/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/panoptid/argus-go.svg)](https://pkg.go.dev/github.com/panoptid/argus-go)
[![Go 1.22+](https://img.shields.io/badge/go-1.22%2B-00ADD8.svg)](go.mod)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

The official Go client for **PanoptID Argus**, a real-time antifraud API for OTP and
login flows. Before you send an SMS code or accept a login, you ask Argus; it answers
`allow`, `challenge` or `block`. Afterwards you report what happened (the code was
verified, the login failed), and that feedback is what makes SMS pumping and credential
stuffing visible.

```text
your service                              Argus
   |  1. EvaluateOTPSend(ip, phone, ...)    |
   |--------------------------------------->|   hashes only, never the phone number
   |        allow | challenge | block       |
   |<---------------------------------------|
   |  2. send the OTP (or not)              |
   |  3. RecordOTPVerify(decision id)       |
   |--------------------------------------->|
```

- **No dependencies.** Standard library only, Go 1.22 or newer.
- **Fails open, always.** A timeout, an outage or a rejected key never stops your user:
  the decision is `allow`, and the cause is in the result and in the log.
- **Private by construction.** Phone numbers, account ids and device ids are hashed with
  HMAC-SHA256 in your process. Argus receives the hashes and a short phone prefix.
- **Circuit breakers.** During an outage a handful of requests wait for a timeout, not
  every one of them. Evaluations, outcome reports and IP intelligence each have their own.
- **`argus-doctor`**, a command that tells you which timeouts fit your server.

## Contents

- [Installation](#installation)
- [Quick start: OTP](#quick-start-otp)
- [Quick start: login](#quick-start-login)
- [Channels](#channels)
- [IP intelligence](#ip-intelligence)
- [Configuration](#configuration)
- [Timeouts](#timeouts)
- [When Argus gives no answer](#when-argus-gives-no-answer)
- [Privacy and hashing](#privacy-and-hashing)
- [Phone numbers](#phone-numbers)
- [argus-doctor](#argus-doctor)
- [Testing your integration](#testing-your-integration)
- [Versioning, contributing, security, license](#versioning-contributing-security-license)

## Installation

```bash
go get github.com/panoptid/argus-go
```

```go
import "github.com/panoptid/argus-go" // package argus
```

You need an API key from PanoptID and an HMAC secret that you generate yourself and
keep:

```bash
openssl rand -hex 32
```

## Quick start: OTP

Create one client per process and share it. It owns the connection pool and the circuit
breaker, and is safe for concurrent use.

```go
client, err := argus.New(argus.Config{
	APIKey:            os.Getenv("ARGUS_API_KEY"),
	HMACSecret:        os.Getenv("ARGUS_HMAC_SECRET"),
	DefaultCountryISO: "ID", // optional: reads 0812... as +62812...
})
if err != nil {
	log.Fatal(err) // only configuration errors, only here
}
```

Ask before you send the code:

```go
decision := client.EvaluateOTPSend(r.Context(), argus.EvaluateInput{
	IP:       clientIP, // the end user's address, see the note below
	Phone:    phone,    // hashed locally, never sent
	DeviceID: deviceID, // optional, hashed locally, never sent
	Channel:  argus.ChannelSMS,
})

switch {
case decision.Blocked():
	http.Error(w, "Please try again later.", http.StatusTooManyRequests)
	return
case decision.Challenged():
	// Ask for a CAPTCHA first, then send the code.
}

// Send the OTP and store decision.DecisionID next to it.
```

Report what happened. The share of codes that get verified is the strongest signal
against SMS pumping, so report **every** successful verification:

```go
client.RecordOutcomeAsync(r.Context(), argus.OutcomeInput{
	DecisionID: storedDecisionID,
	Type:       argus.OutcomeOTPVerify,
})
```

`RecordOutcomeAsync` returns at once and survives the end of the HTTP request. When
`DecisionID` is blank (the normal result of a fail-open decision), it returns `false`
immediately without consuming a queue slot or counting a dropped outcome. A report
that fails with a transport error is sent once more after 250 ms while the circuit breaker
is closed; Argus deduplicates it. Reports that are lost all the same are logged at warning
level, at most once every ten seconds, and counted: export `client.DroppedOutcomes()` as a
metric. Deliver the reports in flight before the process exits:

```go
ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
defer cancel()
_ = client.Shutdown(ctx)
```

In a queue worker or a command use the synchronous methods: `RecordOTPVerify`,
`RecordOTPSendFailed` and `RecordOutcome`. All of them accept the empty decision id that
a fail-open decision has, and skip it.

Set `IdempotencyKey` on `EvaluateInput` if your own endpoint may be retried: for 60
seconds Argus answers a repeated key with the same decision when the payload matches.
Reuse a key **only** for network retries of the exact same attempt — generate a fresh key
for every new user click, resend, or delivery-channel cascade step (reusing a key with
different attributes returns HTTP `409 Conflict` and fails open).

> **Pass the end user's IP address, without a port.** `r.RemoteAddr` includes a port, and
> behind a load balancer it is the balancer's address. Take the address from a header that
> your own proxy sets, and never trust one that a client can send. An address with a port
> is refused, with `FailOpenReason` `invalid_ip`.

## Quick start: login

```go
decision := client.EvaluateLoginAttempt(r.Context(), argus.EvaluateInput{
	IP:        clientIP,
	AccountID: login,                 // hashed locally, never sent
	JA4:       r.Header.Get("X-JA4"), // optional: the TLS fingerprint from your own proxy
})
if decision.Blocked() {
	http.Error(w, "Please try again later.", http.StatusTooManyRequests)
	return
}

if checkPassword(login, password) {
	client.RecordLoginSucceeded(ctx, decision.DecisionID)
} else {
	client.RecordLoginFailed(ctx, decision.DecisionID)
}
```

When you learn the truth later, tell Argus: `RecordFraudConfirmed` for confirmed fraud,
`RecordFalsePositive` for a legitimate user who was challenged or blocked.

## Channels

`EvaluateInput.Channel` is optional. Pass the delivery channel on OTP evaluations; omit
it for login attempts.

Well-known OTP delivery channel constants:

| Constant | Wire value |
|---|---|
| `argus.ChannelSMS` | `sms` |
| `argus.ChannelWhatsApp` | `whatsapp` |
| `argus.ChannelTelegram` | `telegram` |
| `argus.ChannelViber` | `viber` |
| `argus.ChannelVoice` | `voice` |
| `argus.ChannelFlashCall` | `flashcall` |
| `argus.ChannelPush` | `push` |
| `argus.ChannelRCS` | `rcs` |
| `argus.ChannelEmail` | `email` |
| `argus.ChannelLine` | `line` |
| `argus.ChannelZalo` | `zalo` |
| `argus.ChannelWeChat` | `wechat` |
| `argus.ChannelKakaoTalk` | `kakaotalk` |

Any custom channel slug matching `^[a-z][a-z0-9_-]{1,31}$` (2 to 32 ASCII characters,
starting with a lowercase letter, followed by lowercase letters, digits, `_` or `-`) is
also accepted. Non-legacy channels (anything other than `sms`, `whatsapp`, `voice`,
`email`) require Argus engine `>= v3.1.1`; older engine versions reject them with HTTP
`422` and the SDK fails open (`http_422`), leaving protection off for those requests:

```go
decision := client.EvaluateOTPSend(r.Context(), argus.EvaluateInput{
	IP:      clientIP,
	Phone:   phone,
	Channel: argus.Channel("telegram-gateway"), // or argus.Channel("vk")
})
```

Leading and trailing whitespace is trimmed and ASCII uppercase letters are lowercased
before validation (for example, `argus.Channel("Telegram")` is sent as `"telegram"`). A
value that does not match `^[a-z][a-z0-9_-]{1,31}$` is omitted from the request rather
than failing the evaluation.

## IP intelligence

`NetIntel` and `Lookup` return an ordinary Go error, always an `*argus.Error`:

```go
intel, err := client.NetIntel(ctx, "203.0.113.42")
if err != nil {
	return err
}
if intel.NetType != nil && intel.NetType.Kind == "hosting" {
	// a data centre address, unusual for a person
}
```

`Lookup` reads the public geolocation record. It sends no API key:

```go
record, err := client.Lookup(ctx, "198.51.100.10", argus.WithLocale("de"))
if errors.Is(err, argus.ErrNotFound) {
	// no record for this address
}
```

## Configuration

Only `APIKey` and `HMACSecret` are required. Every zero field takes its default.

| Field | Default | Meaning |
|---|---|---|
| `BaseURL` | `https://api.panoptid.online` | HTTPS only; `http://` is accepted for loopback |
| `APIKey` | | Bearer token of your application |
| `HMACSecret` | | Keys the hashing of identifiers, used byte for byte |
| `HMACKeyVersion` | `v1` | Label of the secret: `v1`, `v2`, ... |
| `DefaultCountryISO` | none | Country of phone numbers typed in national format |
| `PhonePrefixDigits` | `5` | Digits of `phone_prefix`, 2 to 7 |
| `ConnectTimeout` | `300ms` | DNS, TCP and TLS together, at most `EvalTimeout` |
| `EvalTimeout` | `500ms` | One whole evaluation |
| `EventsTimeout` | `1s` | One whole outcome report |
| `NetIntelTimeout` | `1s` | One `NetIntel` or `Lookup` call |
| `BreakerFailureThreshold` | `5` | Consecutive failures that open the circuit breaker of a route |
| `BreakerOpenDuration` | `15s` | How long it stays open |
| `BreakerMisconfigurationThreshold` | `2` | Consecutive 401, 403 or 404 responses that open it |
| `BreakerMaxRetryAfter` | `30s` | Longest pause a 429 `Retry-After` may impose, 1 s to 5 min |
| `IdempotencyKeyPrefix` | none | Keeps applications that share an API key apart |
| `MaxAsyncOutcomes` | `256` | Limit of outcome reports in flight |
| `Disabled` | `false` | Allow everything without network access |

Timeouts are clamped to 20 ms to 10 s. A shorter deadline on the context you pass in
always wins.

Options replace collaborators:

| Option | Default |
|---|---|
| `WithLogger(*slog.Logger)` | `slog.Default()` |
| `WithHTTPClient(*http.Client)` | a tuned keep-alive HTTP/2 pool that honours `HTTPS_PROXY` |
| `WithBreakerStore(BreakerStore)` | process memory |
| `WithPhoneNormalizer(PhoneNormalizer)` | `DefaultPhoneNormalizer` |
| `WithClock(Clock)` | the system clock |

With your own HTTP client, connection settings (`ConnectTimeout`, the TLS minimum) are up
to its transport. Redirects stay disabled.

## Timeouts

A timeout that is too short is the most common integration mistake: every call fails open
and Argus protects nothing. The defaults suit a server up to about 70 ms away from the
endpoint. For others, start from the round-trip time:

| Round trip to Argus | `ConnectTimeout` | `EvalTimeout` | `EventsTimeout` |
|---|---|---|---|
| under 10 ms | 100 ms | 150 ms | 1000 ms |
| 10 to 70 ms (defaults) | 300 ms | 500 ms | 1000 ms |
| 70 to 150 ms | 400 ms | 600 ms | 1200 ms |
| 150 to 210 ms | 500 ms | 600 ms | 1200 ms |

`EventsTimeout` stays at `max(1000 ms, 2 * EvalTimeout)` (matching `argus-doctor`'s
floor) so outcome reports are not lost when an evaluation barely succeeded.

A running service keeps its connection open, so a call costs about one round trip. A new
connection costs two or three more, for TCP and TLS. At 150 to 210 ms the first request after a
quiet period may therefore fail open; the connection it started is kept for the next one.
Use 700 / 1000 / 2000 ms if even that request must be evaluated.

Do not guess: run [`argus-doctor`](#argus-doctor) on the production host.

## When Argus gives no answer

`EvaluateOTPSend` and `EvaluateLoginAttempt` return no error and never panic. Without a
usable answer the decision is `allow`, `FailOpen` is `true`, `FailOpenReason` is a stable
string for your metrics, and `Err` is the cause:

```go
if decision.FailOpen {
	metrics.Inc("argus_fail_open", string(decision.FailOpenReason))
}
if errors.Is(decision.Err, argus.ErrBreakerOpen) {
	// for callers that want to apply rules of their own meanwhile
}
```

| `FailOpenReason` | Cause | Log level | Circuit breaker |
|---|---|---|---|
| `transport_error` | Timeout, connection or TLS failure | warn | counts as a failure |
| `http_503` and other 5xx | Argus is in trouble | warn | counts as a failure |
| `http_301` and other 3xx | Redirect refused, `BaseURL` is wrong | warn | counts as a failure |
| `invalid_response` | Not an Argus response | warn | counts as a failure |
| `rate_limited` | 429 | warn | opens for `Retry-After`, 1 s to `BreakerMaxRetryAfter` |
| `http_401`, `http_403`, `http_404` | Wrong API key or `BaseURL` | **error**, every time | opens after `BreakerMisconfigurationThreshold` in a row |
| `http_422` and other 4xx | Request rejected, e.g. the clock is off | error | resets failure streak and closes a half-open probe (endpoint is reachable; ignored while open) |
| `breaker_open` | Skipped while the breaker is open | warn, once per period | |
| `canceled` | Your context ended first | debug or warn | no effect |
| `invalid_ip`, `invalid_event_type` | Nothing was sent | warn | no effect |
| `disabled` | `Config.Disabled` | none | |
| `internal_error` | A panic was recovered | error | no effect |

Alert on the error level: a wrong API key looks healthy from the outside, because
everything is allowed.

After `BreakerOpenDuration` one request per process tests the endpoint while the others
keep failing open. If it succeeds, the breaker closes.

Evaluations, outcome reports and `NetIntel` each have a breaker of their own. An outage of
`/v1/evaluate` opens the breaker of evaluations even while outcome reports keep succeeding,
and a 429 on one route does not pause the others. A single 401, 403 or 404 does not open a
breaker either, so that one stray answer of a proxy cannot switch protection off.

### Sharing the breaker between processes

State in process memory is right for a long-lived service. For many short-lived processes,
implement `BreakerStore` on Redis or Valkey, here with
[go-redis](https://github.com/redis/go-redis) v9:

<details>
<summary>RedisBreakerStore</summary>

```go
// ContextTimeoutEnabled makes go-redis honour the 50 ms deadline of each operation.
store := RedisBreakerStore{Client: redis.NewClient(&redis.Options{
	Addr:                  "redis.example.com:6379",
	ContextTimeoutEnabled: true,
})}
client, err := argus.New(cfg, argus.WithBreakerStore(store))
```

```go
type RedisBreakerStore struct{ Client *redis.Client }

func (s RedisBreakerStore) Load(ctx context.Context, key string) (argus.BreakerState, error) {
	fields, err := s.Client.HGetAll(ctx, key).Result() // empty when the key does not exist
	if err != nil {
		return argus.BreakerState{}, err
	}
	var state argus.BreakerState
	state.Failures, _ = strconv.Atoi(fields["failures"])
	if ms, _ := strconv.ParseInt(fields["open_until"], 10, 64); ms > 0 {
		state.OpenUntil = time.UnixMilli(ms)
	}
	return state, nil
}

// The time to live only ever grows: a failure must not cut short an open period
// that is stored under the same key.
var addFailureScript = redis.NewScript(`
local failures = redis.call('HINCRBY', KEYS[1], 'failures', 1)
if redis.call('PTTL', KEYS[1]) < tonumber(ARGV[1]) then
  redis.call('PEXPIRE', KEYS[1], ARGV[1])
end
return failures`)

func (s RedisBreakerStore) AddFailure(ctx context.Context, key string, ttl time.Duration) (int, error) {
	return addFailureScript.Run(ctx, s.Client, []string{key}, ttl.Milliseconds()).Int()
}

func (s RedisBreakerStore) ClearFailures(ctx context.Context, key string) error {
	return s.Client.HDel(ctx, key, "failures").Err()
}

// A longer open period that is already stored wins, and so does a longer time to live.
var openScript = redis.NewScript(`
redis.call('HSET', KEYS[1], 'failures', ARGV[1])
if tonumber(redis.call('HGET', KEYS[1], 'open_until') or 0) < tonumber(ARGV[2]) then
  redis.call('HSET', KEYS[1], 'open_until', ARGV[2])
end
if redis.call('PTTL', KEYS[1]) < tonumber(ARGV[3]) then
  redis.call('PEXPIRE', KEYS[1], ARGV[3])
end
return 1`)

func (s RedisBreakerStore) Open(ctx context.Context, key string, state argus.BreakerState, ttl time.Duration) error {
	return openScript.Run(ctx, s.Client, []string{key},
		state.Failures, state.OpenUntil.UnixMilli(), ttl.Milliseconds()).Err()
}
```

</details>

A call waits for a store operation at most 50 ms, and at most a quarter of its own
timeout, which the wait counts against. An operation that takes longer, even one that
ignores its context, is abandoned. A store that fails or hangs is left alone for five
seconds, during which every process relies on the breaker it always keeps in its own
memory, so a store that is down costs the sharing, never an evaluation.

## Privacy and hashing

Phone numbers, account ids and device ids never leave your process. What Argus receives:

| You pass | Argus receives |
|---|---|
| `Phone` | `phone_hash`, the first `PhonePrefixDigits` digits but never the last four, the country |
| `AccountID` | `account_hash` |
| `DeviceID` | `device_hash` |
| `IP`, `Channel`, `MarketCountryISO`, `Context`, `JA4`, `Attestation` | as given, after normalization and validation |
| `EventID`, `IdempotencyKey` | as given: do not put personal data in them |

A hash is the key version, a colon and the lowercase hexadecimal HMAC-SHA256:

```text
v1:hex(HMAC-SHA256(secret, "phone:"   + E.164 number))
v1:hex(HMAC-SHA256(secret, "account:" + account id, trimmed, A-Z lower-cased))
v1:hex(HMAC-SHA256(secret, "device:"  + device id, trimmed))
```

Trimming removes space, tab, line feed, carriage return, NUL and vertical tab.

Use these vectors to check another implementation. The secret is
`argus-example-hmac-secret-change-me`, the key version `v1`:

| Kind | Input | Hash |
|---|---|---|
| phone | `+12025550100` | `v1:06bf8ce17689765d9dde5877a7900c0b3206b4eec711bcad1ed93447e68e0ac5` |
| account | `user_42@example.com` | `v1:cd271772dee1fafb508a3abb967eae72dd6d4171d15cb573327a8a9849e5280a` |
| device | `dev-9f8e7d6c` | `v1:7dec0f52d9b95fb4ad69a735d617dea3776e6d5cb8b82d688014668d2cc80649` |

`argus.NewEntityHasher` produces the same hashes outside the client, for example in a data
pipeline.

**Keep the secret stable.** Argus recognizes a phone number by its hash, so a new secret
starts every history from zero. If you must change it, raise `HMACKeyVersion` at the same
time. Every service that reports to the same Argus application needs the same secret.

**Logs** contain no secret, phone number, account id, device id, end-user IP address or
response body. Printing, logging or JSON-encoding a `Config` shows `***REDACTED***` in place of both
secrets, and doing so with an `EvaluateInput` masks the IP address and the identifiers.

## Phone numbers

The built-in normalizer turns what people type into E.164:

| Input | `DefaultCountryISO` | Result |
|---|---|---|
| `+1 (202) 555-0100` | any | `+12025550100` |
| `0012025550100` | any | `+12025550100` |
| `0812 0000 0000` | `ID` | `+6281200000000` |
| `62 812 0000 0000` | `ID` | `+6281200000000` |
| `8 900 000-00-00` | `RU` | `+79000000000` |
| `900 000-00-00` | `RU` | `+79000000000` |
| `(202) 555-0100` | `US` | `+12025550100` |
| `812 0000 0000` | `ID` | not read |
| `12025550100` | none | `+12025550100` |

It also reads Arabic, Persian, Devanagari, Bengali, Thai, Lao, Myanmar, Khmer and
full-width digits. `PhoneCountryISO` on the input overrides `DefaultCountryISO` for one
call.

For multi-country applications that serve several markets under one API key, set
`EvaluateInput.MarketCountryISO` (ISO 3166-1 alpha-2, e.g. `"ID"`, `"KZ"`) to report the
business market/flow separately from the destination phone country:

```go
decision := client.EvaluateOTPSend(r.Context(), argus.EvaluateInput{
	IP:               clientIP,
	Phone:            phone,            // E.164, e.g. "+4915123456789"
	Channel:          argus.ChannelSMS, // or argus.ChannelWhatsApp, argus.ChannelTelegram, argus.ChannelVoice
	MarketCountryISO: marketCountryISO, // e.g. "ID" (the market/flow the user is registering in)
})
```

`MarketCountryISO` is strictly opt-in and never derived from `DefaultCountryISO` or
`Phone`. Setting `market_country_iso` requires Argus engine `>= v3.1.0`; older engines
reject unknown fields with HTTP 422 and the client fails open (`http_422`), so upgrade
the engine before setting it.

For additional client dimensions (for example `brand`, `locale`, `flow`, or `platform`),
pass `EvaluateInput.Context` (requires Argus engine `>= v3.2.0`). Up to 16 lowercase
key/value pairs are sent under `attributes.context`; keys and values are trimmed and
ASCII-lowercased locally, and invalid, sensitive, or PII-like entries are omitted
without failing the evaluation or logging key names. Note that adding a map field makes
`EvaluateInput` non-comparable with `==`; do not mutate `Context` concurrently during
`Evaluate`.

It knows trunk prefixes and calling codes, not numbering plans. With a country, digits
without `+` or `00` are read with its trunk prefix, then as an international number that
starts with its calling code, then, only for a country whose national numbers all have one
length (the NANP, Russia, Kazakhstan, India and a few others), as a national number without
trunk prefix. Anything else is refused: digits typed for one country are never read as a
number of another. Without a country such digits are read as an international number.

**Pass the exact E.164 number you hand to your SMS gateway** whenever you have it, or plug
in a phone number library with `WithPhoneNormalizer`. A number that cannot be read costs
only the phone signals, not the evaluation, and is reported at warning level, at most once
every ten seconds.

## argus-doctor

Run it on the host that will run your service, before you go live:

```bash
export ARGUS_API_KEY=...
go run github.com/panoptid/argus-go/cmd/argus-doctor@latest
```

Or build a static binary and copy it there:

```bash
CGO_ENABLED=0 go build ./cmd/argus-doctor
```

It measures new and pooled connections, recommends timeouts, checks the API key with a
read-only call, verifies the hashing test vectors and compares the clock with the
server's. Argus rejects evaluations from a clock that is more than five minutes off.

A report from a host far away from the endpoint looks like this (the numbers are
illustrative):

```text
PanoptID Argus doctor (argus-go 1.0.0)
Endpoint: https://api.panoptid.online

[ OK ] runtime      go1.24.0 linux/amd64
[ OK ] hmac         All three HMAC-SHA256 test vectors match the specification.
[ OK ] hmac-secret  ARGUS_HMAC_SECRET is set (64 bytes).
[ OK ] config       The endpoint URL is acceptable.
[ OK ] network      40 of 40 requests were answered over HTTP/2.0 and TLS 1.3.
[INFO] cold         New connection: DNS+TCP+TLS p50 364 ms, p95 380 ms; whole request p50 546 ms, p95 560 ms.
[INFO] keep-alive   Pooled connection: whole request p50 182 ms, p95 190 ms. This is what most calls of a running service cost.
[ OK ] api-key      API key accepted; /v1/netintel/8.8.8.8 answered (AS15169 Google LLC).
[ OK ] clock        This host is 1s ahead of the Argus clock; the limit is 5 minutes.

Recommended timeouts for this host:

	argus.Config{
		ConnectTimeout: 600 * time.Millisecond,
		EvalTimeout:    700 * time.Millisecond,
		EventsTimeout:  1400 * time.Millisecond,
	}

Result: OK (0 failed, 0 warnings)
```

The recommendation leaves room for a whole cold request, so it can be more generous than
the table above.

| Option | Environment | Meaning |
|---|---|---|
| `--base-url` | `ARGUS_BASE_URL` | Endpoint, default `https://api.panoptid.online` |
| `--api-key` | `ARGUS_API_KEY` | API key; prefer the environment, command lines are visible to other users |
| `--samples` | | Measured requests per connection mode, 3 to 100, default 20 |
| `--no-network` | | Skip network reachability, latency, API key and clock checks (validates runtime, hashing, secret and URL config offline) |
| `--json` | | Report as JSON (canonical schema v2: `schema_version: 2`, `sdk: "argus-go"`) |
| `--version` | | Print the version |

With `--json`, `argus-doctor` emits canonical schema v2 (`schema_version: 2`,
`sdk: "argus-go"`, `version`, `base_url`, `ok`, `checks`, and optional `latency_ms` and
`recommended_timeouts_ms`, which are omitted when network checks are skipped or fail).
Compared to earlier `argus-go` releases, schema v2 is additive on the existing
`snake_case` keys (adding `schema_version` and `sdk` to match the other PanoptID SDKs;
only consumers that strictly reject unknown fields need updating). Across SDKs,
`latency_ms.keep_alive_p95` is optional where only cold connections are measured;
`argus-go` always includes it when `latency_ms` is present.

The exit status is 0 when no check failed, 1 when one did and 2 on a usage error.

## Testing your integration

`Config{Disabled: true}` needs no credentials and no network: every decision is `allow`,
with `FailOpenReason` `disabled`. To test the other verdicts, point `BaseURL` at an
`httptest.Server`:

```go
server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	io.WriteString(w, `{"decision_id":"019400d6-5c00-7000-8000-000000000001","decision":"block"}`)
}))
defer server.Close()

client, err := argus.New(argus.Config{BaseURL: server.URL, APIKey: "test", HMACSecret: "test"})
```

## Versioning, contributing, security, license

This module follows [semantic versioning](https://semver.org/); changes are listed in
[CHANGELOG.md](CHANGELOG.md). See [CONTRIBUTING.md](CONTRIBUTING.md) before you open a pull
request and [SECURITY.md](SECURITY.md) to report a vulnerability. Released under the
[MIT License](LICENSE).
