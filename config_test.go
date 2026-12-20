package argus

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestNewAppliesDefaults(t *testing.T) {
	c, err := New(Config{APIKey: testAPIKey, HMACSecret: testHMACSecret})
	if err != nil {
		t.Fatal(err)
	}
	want := Config{
		BaseURL:                 "https://api.panoptid.online",
		APIKey:                  Redacted,
		HMACSecret:              Redacted,
		HMACKeyVersion:          "v1",
		PhonePrefixDigits:       5,
		ConnectTimeout:          300 * time.Millisecond,
		EvalTimeout:             500 * time.Millisecond,
		EventsTimeout:           time.Second,
		NetIntelTimeout:         time.Second,
		BreakerFailureThreshold: 5,
		BreakerOpenDuration:     15 * time.Second,

		BreakerMisconfigurationThreshold: 2,
		BreakerMaxRetryAfter:             30 * time.Second,
		MaxAsyncOutcomes:                 256,
	}
	if got := c.Config(); got != want {
		t.Errorf("Config() = %v\nwant       %v", got, want)
	}
}

func TestNewClamps(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   Config
		get  func(Config) any
		want any
	}{
		{"timeout floor", Config{EvalTimeout: time.Millisecond}, func(c Config) any { return c.EvalTimeout }, MinTimeout},
		{"timeout ceiling", Config{EvalTimeout: time.Hour}, func(c Config) any { return c.EvalTimeout }, MaxTimeout},
		{"negative timeout", Config{EvalTimeout: -1}, func(c Config) any { return c.EvalTimeout }, DefaultEvalTimeout},
		{"events ceiling", Config{EventsTimeout: time.Hour}, func(c Config) any { return c.EventsTimeout }, MaxTimeout},
		{"netintel floor", Config{NetIntelTimeout: 1}, func(c Config) any { return c.NetIntelTimeout }, MinTimeout},
		{"connect within eval", Config{ConnectTimeout: 900 * time.Millisecond, EvalTimeout: 400 * time.Millisecond},
			func(c Config) any { return c.ConnectTimeout }, 400 * time.Millisecond},
		{"default connect within eval", Config{EvalTimeout: 100 * time.Millisecond},
			func(c Config) any { return c.ConnectTimeout }, 100 * time.Millisecond},
		{"prefix floor", Config{PhonePrefixDigits: 1}, func(c Config) any { return c.PhonePrefixDigits }, 2},
		{"prefix ceiling", Config{PhonePrefixDigits: 15}, func(c Config) any { return c.PhonePrefixDigits }, 7},
		{"breaker floor", Config{BreakerOpenDuration: 1}, func(c Config) any { return c.BreakerOpenDuration }, time.Second},
		{"breaker ceiling", Config{BreakerOpenDuration: 48 * time.Hour}, func(c Config) any { return c.BreakerOpenDuration }, time.Hour},
		{"misconfiguration ceiling", Config{BreakerMisconfigurationThreshold: 5000}, func(c Config) any { return c.BreakerMisconfigurationThreshold }, 1000},
		{"retry-after floor", Config{BreakerMaxRetryAfter: time.Millisecond}, func(c Config) any { return c.BreakerMaxRetryAfter }, time.Second},
		{"retry-after ceiling", Config{BreakerMaxRetryAfter: time.Hour}, func(c Config) any { return c.BreakerMaxRetryAfter }, 5 * time.Minute},
		{"country is canonical", Config{DefaultCountryISO: " id "}, func(c Config) any { return c.DefaultCountryISO }, "ID"},
		{"trailing slash", Config{BaseURL: " https://API.panoptid.online/ "}, func(c Config) any { return c.BaseURL }, "https://api.panoptid.online"},
		{"path is kept", Config{BaseURL: "https://argus.example.com:8443/geoip/"}, func(c Config) any { return c.BaseURL }, "https://argus.example.com:8443/geoip"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.in.APIKey, tc.in.HMACSecret = testAPIKey, testHMACSecret
			c, err := New(tc.in)
			if err != nil {
				t.Fatal(err)
			}
			if got := tc.get(c.Config()); got != tc.want {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestNewValidates(t *testing.T) {
	valid := func(change func(*Config)) Config {
		c := Config{APIKey: testAPIKey, HMACSecret: testHMACSecret}
		change(&c)
		return c
	}
	for _, url := range []string{
		"http://localhost:8080", "http://127.0.0.1", "http://[::1]:9000", "http://LOCALHOST", "https://argus.example.com",
	} {
		if _, err := New(valid(func(c *Config) { c.BaseURL = url })); err != nil {
			t.Errorf("BaseURL %q: %v", url, err)
		}
	}
	for name, change := range map[string]func(*Config){
		"no API key":           func(c *Config) { c.APIKey = "  " },
		"API key with newline": func(c *Config) { c.APIKey = "key\r\nX-Injected: 1" },
		"API key not ASCII":    func(c *Config) { c.APIKey = "k\u00e9y" },
		"no HMAC secret":       func(c *Config) { c.HMACSecret = "" },
		"key version":          func(c *Config) { c.HMACKeyVersion = "v0" },
		"country":              func(c *Config) { c.DefaultCountryISO = "IDN" },
		"idempotency prefix":   func(c *Config) { c.IdempotencyKeyPrefix = "a b" },
		"plain http":           func(c *Config) { c.BaseURL = "http://api.panoptid.online" },
		"plain http, look-alike host": func(c *Config) {
			c.BaseURL = "http://localhost.example.com"
		},
		"plain http, private address": func(c *Config) { c.BaseURL = "http://10.0.0.5" },
		"plain http, other loopback":  func(c *Config) { c.BaseURL = "http://127.0.0.2" },
		"loopback as user info":       func(c *Config) { c.BaseURL = "http://127.0.0.1@example.com" },
		"credentials":                 func(c *Config) { c.BaseURL = "https://user:hunter2@example.com" },
		"query":                       func(c *Config) { c.BaseURL = "https://example.com/?a=b" },
		"fragment":                    func(c *Config) { c.BaseURL = "https://example.com/#" },
		"relative":                    func(c *Config) { c.BaseURL = "api.panoptid.online" },
		"other scheme":                func(c *Config) { c.BaseURL = "ftp://example.com" },
		"no host":                     func(c *Config) { c.BaseURL = "https://" },
		"unparsable":                  func(c *Config) { c.BaseURL = "https://user:hunter2@exa mple.com:x" },
	} {
		_, err := New(valid(change))
		if !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("%s: err = %v, want ErrInvalidConfig", name, err)
			continue
		}
		assertNoLeaks(t, err.Error())
		if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: the error quotes credentials: %v", name, err)
		}
	}
}

func TestConfigNeverPrintsSecrets(t *testing.T) {
	cfg := Config{APIKey: testAPIKey, HMACSecret: testHMACSecret, HMACKeyVersion: "v3"}
	client, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	outputs := map[string]string{"String": cfg.String(), "GoString": cfg.GoString()}
	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		outputs["Config "+format] = fmt.Sprintf(format, cfg)
		outputs["*Config "+format] = fmt.Sprintf(format, &cfg)
		outputs["nested "+format] = fmt.Sprintf(format, struct{ Argus Config }{cfg})
	}
	encoded, err := json.Marshal(map[string]any{"config": cfg, "pointer": &cfg})
	if err != nil {
		t.Fatal(err)
	}
	outputs["JSON"] = string(encoded)
	var text, jsonLog bytes.Buffer
	slog.New(slog.NewTextHandler(&text, nil)).Info("start", "config", cfg, "nested", struct{ Argus Config }{cfg})
	slog.New(slog.NewJSONHandler(&jsonLog, nil)).Info("start", "config", cfg, "nested", struct{ Argus Config }{cfg})
	outputs["slog text"], outputs["slog JSON"] = text.String(), jsonLog.String()

	for name, out := range outputs {
		assertNoLeaks(t, out)
		if !strings.Contains(out, Redacted) || !strings.Contains(out, "v3") {
			t.Errorf("%s should show masked secrets and the other fields: %s", name, out)
		}
	}

	for _, format := range []string{"%v", "%+v", "%#v"} {
		assertNoLeaks(t, fmt.Sprintf(format, client))
	}
	if out := (Config{BaseURL: "https://user:hunter2@example.com"}).String(); strings.Contains(out, "hunter2") {
		t.Errorf("credentials in an invalid BaseURL are printed: %s", out)
	}
}

func TestDisabledClientAcceptsAnything(t *testing.T) {
	c, err := New(Config{Disabled: true, BaseURL: "::", HMACKeyVersion: "nonsense", HMACSecret: "x", DefaultCountryISO: "???"})
	if err != nil {
		t.Fatal(err)
	}
	if !c.Config().Disabled {
		t.Error("the client should be disabled")
	}
}

func TestRedactor(t *testing.T) {
	redact := newRedactor("s3cret", "", "key")
	for in, want := range map[string]string{
		"connection refused":            "connection refused",
		"bad s3cret":                    "bad " + Redacted,
		"Authorization: Bearer abc.def": "Authorization: Bearer " + Redacted,
		"call +12025550100 now":         "call " + Redacted + " now",
		"line\r\nbreak":                 "line  break",
		"status 503":                    "status 503",
	} {
		if got := redact(in); got != want {
			t.Errorf("redact(%q) = %q, want %q", in, got, want)
		}
	}
	if got := redact(strings.Repeat("\u00e9", 1000)); len(got) > maxDetailBytes+3 {
		t.Errorf("redact returned %d bytes", len(got))
	}
}
