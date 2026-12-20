package argus

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Defaults applied by [New] to every zero field of [Config].
const (
	DefaultBaseURL                 = "https://api.panoptid.online"
	DefaultHMACKeyVersion          = "v1"
	DefaultPhonePrefixDigits       = 5
	DefaultConnectTimeout          = 300 * time.Millisecond
	DefaultEvalTimeout             = 500 * time.Millisecond
	DefaultEventsTimeout           = 1000 * time.Millisecond
	DefaultNetIntelTimeout         = 1000 * time.Millisecond
	DefaultBreakerFailureThreshold = 5
	DefaultBreakerOpenDuration     = 15 * time.Second
	// DefaultBreakerMisconfigurationThreshold is the number of consecutive 401,
	// 403 or 404 responses that opens the circuit breaker.
	DefaultBreakerMisconfigurationThreshold = 2
	DefaultBreakerMaxRetryAfter             = 30 * time.Second
	DefaultMaxAsyncOutcomes                 = 256
)

// Bounds that [New] clamps timeouts to. A timeout is never "wait forever".
const (
	MinTimeout = 20 * time.Millisecond
	MaxTimeout = 10 * time.Second
)

// Redacted replaces every secret in log records and printed values.
const Redacted = "***REDACTED***"

// ErrInvalidConfig is wrapped by every error returned from [New].
var ErrInvalidConfig = errors.New("argus: invalid configuration")

// Config holds the settings of a [Client]. Only APIKey and HMACSecret are
// required; every other zero field takes its documented default.
//
// Printing, logging or JSON-encoding a Config masks both secrets.
type Config struct {
	// BaseURL of the Argus endpoint. HTTPS is mandatory; plain http:// is
	// accepted only for localhost, 127.0.0.1 and [::1].
	// Default: https://api.panoptid.online.
	BaseURL string

	// APIKey is the Bearer token issued for your application.
	APIKey string

	// HMACSecret keys the hashing of phone numbers, account ids and device ids.
	// Generate it yourself (openssl rand -hex 32) and keep it: Argus never needs
	// it. It is used byte for byte, without trimming.
	HMACSecret string

	// HMACKeyVersion labels HMACSecret: v1, v2, ... Move to the next label
	// whenever the secret changes. Default: v1.
	HMACKeyVersion string

	// DefaultCountryISO is the ISO 3166-1 alpha-2 country used to read phone
	// numbers typed in national format, for example "ID" turns 0812... into
	// +62812.... Default: empty, which accepts international formats only.
	DefaultCountryISO string

	// PhonePrefixDigits is how many leading digits of a phone number are sent in
	// clear as phone_prefix, clamped to 2..7. The last four digits of a number are
	// never sent, so a short number gets a shorter prefix. Default: 5.
	PhonePrefixDigits int

	// ConnectTimeout bounds DNS, TCP and TLS set-up of a new connection. It never
	// exceeds EvalTimeout. Default: 300ms.
	ConnectTimeout time.Duration

	// EvalTimeout bounds a whole evaluation. Default: 500ms.
	EvalTimeout time.Duration

	// EventsTimeout bounds a whole outcome report. Keep it at least twice
	// EvalTimeout: a lost otp.verify looks like an OTP nobody verified.
	// Default: 1s.
	EventsTimeout time.Duration

	// NetIntelTimeout bounds NetIntel and Lookup calls. Default: 1s.
	NetIntelTimeout time.Duration

	// BreakerFailureThreshold is the number of consecutive transport errors or
	// 5xx responses that opens the circuit breaker of a route. Evaluations,
	// outcome reports and NetIntel each have their own. Default: 5.
	BreakerFailureThreshold int

	// BreakerOpenDuration is how long the breaker stays open before it lets a
	// probe through. Default: 15s.
	BreakerOpenDuration time.Duration

	// BreakerMisconfigurationThreshold is the number of consecutive 401, 403 or
	// 404 responses that opens the breaker for BreakerOpenDuration. Each of them
	// is logged at error level. Default: 2.
	BreakerMisconfigurationThreshold int

	// BreakerMaxRetryAfter caps how long a 429 response keeps the breaker open,
	// whatever its Retry-After header asks for. Clamped to 1s..5m. Default: 30s.
	BreakerMaxRetryAfter time.Duration

	// IdempotencyKeyPrefix is prepended to every Idempotency-Key, to keep several
	// applications that share an API key apart. Up to 64 characters of
	// A-Z a-z 0-9 . _ : -
	IdempotencyKeyPrefix string

	// MaxAsyncOutcomes bounds the outcome reports RecordOutcomeAsync may have in
	// flight at once. Default: 256.
	MaxAsyncOutcomes int

	// Disabled makes every evaluation fail open immediately, without network
	// access and without requiring credentials. Meant for development and tests.
	Disabled bool
}

var (
	apiKeyPattern     = regexp.MustCompile(`^[\x21-\x7E]+$`)
	keyVersionPattern = regexp.MustCompile(`^v[1-9][0-9]*$`)
	keyPrefixPattern  = regexp.MustCompile(`^[A-Za-z0-9._:-]{0,64}$`)
	countryPattern    = regexp.MustCompile(`^[A-Z]{2}$`)
)

// normalized returns c with defaults applied and every bound enforced.
func (c Config) normalized() (Config, error) {
	c.PhonePrefixDigits = clampPrefixDigits(orDefault(c.PhonePrefixDigits, DefaultPhonePrefixDigits))
	c.EvalTimeout = clampTimeout(c.EvalTimeout, DefaultEvalTimeout)
	c.ConnectTimeout = min(clampTimeout(c.ConnectTimeout, DefaultConnectTimeout), c.EvalTimeout)
	c.EventsTimeout = clampTimeout(c.EventsTimeout, DefaultEventsTimeout)
	c.NetIntelTimeout = clampTimeout(c.NetIntelTimeout, DefaultNetIntelTimeout)
	c.BreakerFailureThreshold = min(orDefault(c.BreakerFailureThreshold, DefaultBreakerFailureThreshold), 1000)
	c.BreakerOpenDuration = min(max(orDefault(c.BreakerOpenDuration, DefaultBreakerOpenDuration), time.Second), time.Hour)
	c.BreakerMisconfigurationThreshold = min(orDefault(c.BreakerMisconfigurationThreshold, DefaultBreakerMisconfigurationThreshold), 1000)
	c.BreakerMaxRetryAfter = min(max(orDefault(c.BreakerMaxRetryAfter, DefaultBreakerMaxRetryAfter), time.Second), maxRetryAfter)
	c.MaxAsyncOutcomes = min(orDefault(c.MaxAsyncOutcomes, DefaultMaxAsyncOutcomes), 100_000)
	if c.BaseURL == "" {
		c.BaseURL = DefaultBaseURL
	}
	if c.HMACKeyVersion == "" {
		c.HMACKeyVersion = DefaultHMACKeyVersion
	}
	if c.Disabled {
		// A disabled client never touches the network, so it must not refuse to
		// start because of a setting it will not use.
		c.DefaultCountryISO, _ = parseCountryISO(c.DefaultCountryISO)
		return c, nil
	}

	var err error
	if c.BaseURL, err = normalizeBaseURL(c.BaseURL); err != nil {
		return Config{}, err
	}
	c.APIKey = strings.TrimSpace(c.APIKey)
	switch {
	case c.APIKey == "":
		return Config{}, invalidConfig("APIKey is required")
	case !apiKeyPattern.MatchString(c.APIKey):
		return Config{}, invalidConfig("APIKey must consist of visible ASCII characters")
	case c.HMACSecret == "":
		return Config{}, invalidConfig("HMACSecret is required; generate one with: openssl rand -hex 32")
	case !keyVersionPattern.MatchString(c.HMACKeyVersion):
		return Config{}, invalidConfig("HMACKeyVersion must match " + keyVersionPattern.String())
	case !keyPrefixPattern.MatchString(c.IdempotencyKeyPrefix):
		return Config{}, invalidConfig("IdempotencyKeyPrefix must match " + keyPrefixPattern.String())
	}
	if c.DefaultCountryISO != "" {
		iso, ok := parseCountryISO(c.DefaultCountryISO)
		if !ok {
			return Config{}, invalidConfig("DefaultCountryISO must be a two-letter ISO 3166-1 code")
		}
		c.DefaultCountryISO = iso
	}
	return c, nil
}

// normalizeBaseURL validates raw and returns it without a trailing slash. Its
// errors never quote raw, which may carry credentials by mistake.
func normalizeBaseURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if strings.ContainsAny(raw, "?#") {
		return "", invalidConfig("BaseURL must not contain a query string or a fragment")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "", invalidConfig("BaseURL must be an absolute URL such as " + DefaultBaseURL)
	}
	if u.User != nil {
		return "", invalidConfig("BaseURL must not contain credentials")
	}
	switch u.Scheme {
	case "https":
	case "http":
		switch strings.ToLower(u.Hostname()) {
		case "localhost", "127.0.0.1", "::1":
		default:
			return "", invalidConfig("BaseURL must use https://; plain http:// is accepted only for localhost, 127.0.0.1 and [::1]")
		}
	default:
		return "", invalidConfig("BaseURL must use https://")
	}
	return u.Scheme + "://" + strings.ToLower(u.Host) + strings.TrimRight(u.EscapedPath(), "/"), nil
}

func invalidConfig(message string) error {
	return fmt.Errorf("%w: %s", ErrInvalidConfig, message)
}

// orDefault returns value, or def when value is zero or negative.
func orDefault[T int | time.Duration](value, def T) T {
	if value <= 0 {
		return def
	}
	return value
}

func clampTimeout(value, def time.Duration) time.Duration {
	return min(max(orDefault(value, def), MinTimeout), MaxTimeout)
}

// parseCountryISO canonicalizes an ISO 3166-1 alpha-2 code to upper case.
func parseCountryISO(raw string) (string, bool) {
	iso := strings.ToUpper(strings.TrimSpace(raw))
	if !countryPattern.MatchString(iso) {
		return "", false
	}
	return iso, true
}

func mask(secret string) string {
	if secret == "" {
		return ""
	}
	return Redacted
}

// plainConfig has the fields of Config without its methods, so that it can be
// formatted without recursion.
type plainConfig Config

func (c Config) redacted() plainConfig {
	c.APIKey = mask(c.APIKey)
	c.HMACSecret = mask(c.HMACSecret)
	if strings.Contains(c.BaseURL, "@") {
		// Not valid, but a Config can be printed before New rejects it.
		c.BaseURL = Redacted
	}
	return plainConfig(c)
}

// String implements fmt.Stringer with the secrets masked.
func (c Config) String() string {
	return fmt.Sprintf("argus.Config%+v", c.redacted())
}

// GoString implements fmt.GoStringer with the secrets masked.
func (c Config) GoString() string {
	return strings.Replace(fmt.Sprintf("%#v", c.redacted()), "argus.plainConfig", "argus.Config", 1)
}

// LogValue implements slog.LogValuer with the secrets masked.
func (c Config) LogValue() slog.Value {
	return slog.StringValue(c.String())
}

// MarshalJSON implements json.Marshaler with the secrets masked.
func (c Config) MarshalJSON() ([]byte, error) {
	return json.Marshal(c.redacted())
}
