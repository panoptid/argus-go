package argus

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testAPIKey     = "test-api-key-0123456789abcdef"
	testHMACSecret = "argus-example-hmac-secret-change-me"
	testDecisionID = "019b8a14-c210-7d3e-8b1a-4f9e2c1108ab"
	testPhone      = "+12025550100"
	testAccount    = "user_42@example.com"
	testDevice     = "dev-9f8e7d6c"
	testIP         = "203.0.113.42"

	phoneHash   = "v1:06bf8ce17689765d9dde5877a7900c0b3206b4eec711bcad1ed93447e68e0ac5"
	accountHash = "v1:cd271772dee1fafb508a3abb967eae72dd6d4171d15cb573327a8a9849e5280a"
	deviceHash  = "v1:7dec0f52d9b95fb4ad69a735d617dea3776e6d5cb8b82d688014668d2cc80649"

	allowBody = `{"decision_id":"` + testDecisionID + `","decision":"allow","ruleset_version":"2026-12-11.1","reasons":[],` +
		`"shadow":{"decision":"allow","matched_rules":[]},"degraded":false,"degraded_components":[],"degraded_signals":[],"enrichment":{}}`
)

// fakeClock is a settable Clock.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// logBuffer collects log records as JSON lines.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// count returns the number of records at the given level containing text.
func (b *logBuffer) count(level slog.Level, text string) int {
	n := 0
	for _, line := range strings.Split(b.String(), "\n") {
		if strings.Contains(line, `"level":"`+level.String()+`"`) && strings.Contains(line, text) {
			n++
		}
	}
	return n
}

func (b *logBuffer) logger() *slog.Logger {
	return slog.New(slog.NewJSONHandler(b, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// recordedRequest is a request as the server saw it.
type recordedRequest struct {
	Method string
	URI    string // raw request target
	Header http.Header
	Body   string
}

// stubServer records requests and answers with the current handler.
type stubServer struct {
	*httptest.Server
	mu       sync.Mutex
	requests []recordedRequest
	handler  http.HandlerFunc
}

func newStubServer(t *testing.T, handler http.HandlerFunc) *stubServer {
	t.Helper()
	s := &stubServer{handler: handler}
	s.Server = httptest.NewServer(s)
	t.Cleanup(s.Close)
	return s
}

func (s *stubServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	s.requests = append(s.requests, recordedRequest{r.Method, r.RequestURI, r.Header.Clone(), string(body)})
	handler := s.handler
	s.mu.Unlock()
	r.Body = io.NopCloser(bytes.NewReader(body))
	handler(w, r)
}

func (s *stubServer) respond(handler http.HandlerFunc) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.handler = handler
}

func (s *stubServer) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.requests)
}

func (s *stubServer) last(t *testing.T) recordedRequest {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.requests) == 0 {
		t.Fatal("no request reached the server")
	}
	return s.requests[len(s.requests)-1]
}

// reply answers with a fixed status, body and header pairs.
func reply(status int, body string, header ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		for i := 0; i+1 < len(header); i += 2 {
			w.Header().Set(header[i], header[i+1])
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

func testConfig(baseURL string) Config {
	return Config{BaseURL: baseURL, APIKey: testAPIKey, HMACSecret: testHMACSecret}
}

type fixture struct {
	*Client
	server *stubServer
	logs   *logBuffer
	clock  *fakeClock
}

// newFixture returns a client wired to a stub server, a fake clock and a captured
// log. Timeouts are generous so that a loaded CI machine does not cause failures.
func newFixture(t *testing.T, handler http.HandlerFunc, adjust func(*Config), opts ...Option) *fixture {
	t.Helper()
	f := &fixture{server: newStubServer(t, handler), logs: &logBuffer{}, clock: newFakeClock()}
	cfg := testConfig(f.server.URL)
	cfg.EvalTimeout, cfg.EventsTimeout, cfg.NetIntelTimeout = 5*time.Second, 5*time.Second, 5*time.Second
	if adjust != nil {
		adjust(&cfg)
	}
	client, err := New(cfg, append([]Option{WithLogger(f.logs.logger()), WithClock(f.clock)}, opts...)...)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	f.Client = client
	return f
}

// assertNoLeaks fails when text contains a secret or a raw identifier.
func assertNoLeaks(t *testing.T, text string) {
	t.Helper()
	for _, secret := range []string{testAPIKey, testHMACSecret, testPhone, testPhone[1:], testAccount, testDevice} {
		if strings.Contains(text, secret) {
			t.Errorf("%q leaked in: %s", secret, text)
		}
	}
}

// The types and checks below mirror what the Argus server enforces: unknown fields,
// malformed hashes, long prefixes and unknown enum values are rejected with 422.
type strictEvaluateRequest struct {
	EventID    string `json:"event_id"`
	EventType  string `json:"event_type"`
	OccurredAt string `json:"occurred_at"`
	IP         string `json:"ip"`
	Entities   *struct {
		PhoneHash   string `json:"phone_hash"`
		AccountHash string `json:"account_hash"`
		DeviceHash  string `json:"device_hash"`
	} `json:"entities"`
	Attributes *struct {
		PhoneCountryISO  string `json:"phone_country_iso"`
		MarketCountryISO string `json:"market_country_iso"`
		PhonePrefix      string `json:"phone_prefix"`
		Channel          string `json:"channel"`
	} `json:"attributes"`
	Signals *struct {
		JA4         string `json:"ja4"`
		Attestation *struct {
			Status     string  `json:"status"`
			Provider   string  `json:"provider"`
			VerifiedAt *string `json:"verified_at"`
		} `json:"attestation"`
	} `json:"signals"`
}

func decodeStrict(t testing.TB, body string, into any) {
	t.Helper()
	decoder := json.NewDecoder(strings.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		t.Fatalf("the server would reject %s: %v", body, err)
	}
}

// checkEvaluateBody decodes body like the server and validates every field.
func checkEvaluateBody(t testing.TB, body string, now time.Time) strictEvaluateRequest {
	t.Helper()
	var req strictEvaluateRequest
	decodeStrict(t, body, &req)

	match := func(field, value, pattern string) {
		if value != "" && !regexp.MustCompile(pattern).MatchString(value) {
			t.Errorf("%s = %q does not match %s", field, value, pattern)
		}
	}
	if req.EventID == "" || len(req.EventID) > 128 {
		t.Errorf("event_id has %d bytes", len(req.EventID))
	}
	match("event_type", req.EventType, `^(otp\.send|auth\.login_attempt)$`)
	at, err := time.Parse(time.RFC3339Nano, req.OccurredAt)
	if err != nil {
		t.Errorf("occurred_at: %v", err)
	} else if skew := at.Sub(now).Abs(); skew > 5*time.Minute {
		t.Errorf("occurred_at is %s away from now", skew)
	}
	if addr, err := netip.ParseAddr(req.IP); err != nil || addr.Zone() != "" {
		t.Errorf("ip = %q", req.IP)
	}
	const hash = `^v[1-9][0-9]*:[0-9a-f]{64}$`
	if e := req.Entities; e != nil {
		match("phone_hash", e.PhoneHash, hash)
		match("account_hash", e.AccountHash, hash)
		match("device_hash", e.DeviceHash, hash)
	}
	if a := req.Attributes; a != nil {
		match("phone_prefix", a.PhonePrefix, `^\+[1-9][0-9]{1,6}$`)
		match("phone_country_iso", a.PhoneCountryISO, `^[A-Z]{2}$`)
		match("market_country_iso", a.MarketCountryISO, `^[A-Z]{2}$`)
		match("channel", a.Channel, `^(sms|whatsapp|voice|email|web|mobile)$`)
	}
	if s := req.Signals; s != nil {
		match("ja4", s.JA4, `^[tq][0-9a-z]{9}_[0-9a-f]{12}_[0-9a-f]{12}$`)
		if a := s.Attestation; a != nil {
			match("attestation.status", a.Status, `^(pass|fail|none)$`)
			match("attestation.provider", a.Provider, `^(app_attest|play_integrity|firebase_app_check|custom)$`)
			if a.VerifiedAt != nil {
				if _, err := time.Parse(time.RFC3339Nano, *a.VerifiedAt); err != nil {
					t.Errorf("verified_at: %v", err)
				}
			}
		}
	}
	return req
}
