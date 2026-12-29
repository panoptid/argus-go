package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/panoptid/argus-go"
)

const testKey = "test-api-key-0123456789abcdef"

// argusStub answers the probe route like Argus does.
func argusStub(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path != probePath:
		http.NotFound(w, r)
	case r.Header.Get("Authorization") != "Bearer "+testKey:
		w.WriteHeader(http.StatusUnauthorized)
	default:
		_, _ = io.WriteString(w, `{"ip":"8.8.8.8","network":{"asn":64500,"organization":"Example Networks"},"degraded_signals":[]}`)
	}
}

func environment(pairs ...string) func(string) string {
	return func(name string) string {
		for i := 0; i+1 < len(pairs); i += 2 {
			if pairs[i] == name {
				return pairs[i+1]
			}
		}
		return ""
	}
}

func doctorOutput(t *testing.T, env func(string) string, args ...string) (exit int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	exit = run(context.Background(), args, env, &out, &errOut)
	for _, text := range []string{out.String(), errOut.String()} {
		if strings.Contains(text, testKey) {
			t.Errorf("the API key is printed: %s", text)
		}
	}
	return exit, out.String(), errOut.String()
}

func TestHealthyEndpoint(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(argusStub))
	defer server.Close()
	secret := strings.Repeat("s3", 32)

	exit, out, _ := doctorOutput(t, environment("ARGUS_HMAC_SECRET", secret), "--base-url", server.URL, "--api-key", testKey, "--samples", "3")
	if exit != 0 {
		t.Errorf("exit status %d", exit)
	}
	for _, want := range []string{
		"All three HMAC-SHA256 test vectors match", "ARGUS_HMAC_SECRET is set (64 bytes)", "6 of 6 requests were answered",
		"API key accepted", "AS64500 Example Networks", "[ OK ] clock",
		"ConnectTimeout: 300 * time.Millisecond", "EvalTimeout:    500 * time.Millisecond", "EventsTimeout:  1000 * time.Millisecond",
		"Result: OK (0 failed, 0 warnings)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, secret) {
		t.Error("the HMAC secret is printed")
	}
}

func TestColdAndKeepAliveConnections(t *testing.T) {
	var connections atomic.Int64
	server := httptest.NewUnstartedServer(http.HandlerFunc(argusStub))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	count := &tls.Config{RootCAs: roots, VerifyConnection: func(tls.ConnectionState) error {
		connections.Add(1)
		return nil
	}}

	d := doctor{baseURL: server.URL, apiKey: testKey, samples: 4, tlsConfig: count}
	cold, err := d.measure(context.Background(), server.URL, true)
	if err != nil || len(cold) != 4 || connections.Load() != 4 {
		t.Errorf("cold: %d samples over %d connections, %v", len(cold), connections.Load(), err)
	}
	connections.Store(0)
	warm, err := d.measure(context.Background(), server.URL, false)
	if err != nil || len(warm) != 4 || connections.Load() != 1 {
		t.Errorf("keep-alive: %d samples over %d connections, %v", len(warm), connections.Load(), err)
	}
	if warm[0].protocol != "HTTP/2.0 and TLS 1.3" {
		t.Errorf("protocol = %s", warm[0].protocol)
	}
	if cold[0].statusCode != http.StatusOK || warm[0].statusCode != http.StatusOK {
		t.Errorf("status codes = cold:%d warm:%d, want 200", cold[0].statusCode, warm[0].statusCode)
	}
	if cold[0].connect <= 0 || cold[0].connect > cold[0].total {
		t.Errorf("connect %s, total %s", cold[0].connect, cold[0].total)
	}
}

func TestProblemsAreReported(t *testing.T) {
	handle := func(status int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }
	}
	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
		args    []string
		exit    int
		want    string
	}{
		{"wrong key", argusStub, []string{"--api-key", "nope"}, 1, "[FAIL] api-key      API key rejected with HTTP 401"},
		{"no key", argusStub, nil, 0, "[INFO] api-key      No API key was given"},
		{"not Argus", handle(404), []string{"--api-key", testKey}, 1, "answered 404: the base URL does not point at an Argus API"},
		{"redirect", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/elsewhere", http.StatusMovedPermanently)
		},
			[]string{"--api-key", testKey}, 1, "answers with a redirect"},
		{"rate limited", handle(429), []string{"--api-key", testKey}, 0, "[WARN] api-key      Rate limited"},
		{"outage", handle(503), []string{"--api-key", testKey}, 1, "http_503"},
		{"clock", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Date", time.Now().Add(-10*time.Minute).UTC().Format(http.TimeFormat))
			argusStub(w, r)
		}, []string{"--api-key", testKey}, 1, "[FAIL] clock        This host is 10m0s ahead of the Argus clock"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(tc.handler)
			defer server.Close()
			exit, out, _ := doctorOutput(t, environment("ARGUS_BASE_URL", server.URL), append(tc.args, "--samples", "3")...)
			if exit != tc.exit || !strings.Contains(out, tc.want) {
				t.Errorf("exit status %d, want %d with %q in:\n%s", exit, tc.exit, tc.want, out)
			}
		})
	}
}

func TestUnreachableEndpoint(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	server.Close()
	exit, out, _ := doctorOutput(t, environment("ARGUS_API_KEY", testKey), "--base-url", server.URL)
	if exit != 1 || !strings.Contains(out, "[FAIL] network") || strings.Contains(out, "Recommended") {
		t.Errorf("exit status %d:\n%s", exit, out)
	}
}

func TestUnacceptableEndpoint(t *testing.T) {
	exit, out, _ := doctorOutput(t, environment("ARGUS_HMAC_SECRET", "short"), "--base-url", "http://user:hunter2@example.com")
	if exit != 1 || !strings.Contains(out, "[FAIL] config") || strings.Contains(out, "hunter2") {
		t.Errorf("exit status %d:\n%s", exit, out)
	}
	if !strings.Contains(out, "has only 5 bytes") {
		t.Errorf("a short secret deserves a warning:\n%s", out)
	}
	if _, out, _ := doctorOutput(t, environment("ARGUS_HMAC_SECRET", strings.Repeat("x", 40)+"\n"), "--base-url", "ftp://x"); !strings.Contains(out, "whitespace") {
		t.Errorf("a trailing newline deserves a warning:\n%s", out)
	}
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func assertSchemaV2Checks(t *testing.T, raw any) {
	t.Helper()
	items, ok := raw.([]any)
	if !ok || len(items) == 0 {
		t.Fatalf("checks must be a non-empty array, got %T (%v)", raw, raw)
	}
	validStatuses := []string{"ok", "info", "warn", "fail"}
	for i, item := range items {
		obj, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("checks[%d] is %T, want object", i, item)
		}
		wantKeys := []string{"id", "message", "status"}
		if got := sortedKeys(obj); !slices.Equal(got, wantKeys) {
			t.Errorf("checks[%d] keys = %v, want %v", i, got, wantKeys)
		}
		if id, ok := obj["id"].(string); !ok || id == "" {
			t.Errorf("checks[%d].id = %#v, want non-empty string", i, obj["id"])
		}
		if st, ok := obj["status"].(string); !ok || !slices.Contains(validStatuses, st) {
			t.Errorf("checks[%d].status = %#v, want one of %v", i, obj["status"], validStatuses)
		}
		if msg, ok := obj["message"].(string); !ok || msg == "" {
			t.Errorf("checks[%d].message = %#v, want non-empty string", i, obj["message"])
		}
	}
}

func TestJSONReport(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(argusStub))
	defer server.Close()
	exit, out, _ := doctorOutput(t, environment("ARGUS_API_KEY", testKey), "--base-url", server.URL, "--samples", "3", "--json")

	var raw map[string]any
	if err := json.Unmarshal([]byte(out), &raw); err != nil {
		t.Fatalf("%v in %s", err, out)
	}
	wantTopKeys := []string{"base_url", "checks", "latency_ms", "ok", "recommended_timeouts_ms", "schema_version", "sdk", "version"}
	if got := sortedKeys(raw); !slices.Equal(got, wantTopKeys) {
		t.Errorf("top-level keys = %v, want %v", got, wantTopKeys)
	}
	assertSchemaV2Checks(t, raw["checks"])

	latObj, ok := raw["latency_ms"].(map[string]any)
	if !ok {
		t.Fatalf("latency_ms = %T, want object", raw["latency_ms"])
	}
	wantLatKeys := []string{"cold_connect_p95", "cold_total_p95", "keep_alive_p95"}
	if got := sortedKeys(latObj); !slices.Equal(got, wantLatKeys) {
		t.Errorf("latency_ms keys = %v, want %v", got, wantLatKeys)
	}

	recObj, ok := raw["recommended_timeouts_ms"].(map[string]any)
	if !ok {
		t.Fatalf("recommended_timeouts_ms = %T, want object", raw["recommended_timeouts_ms"])
	}
	wantRecKeys := []string{"connect_timeout", "eval_timeout", "events_timeout"}
	if got := sortedKeys(recObj); !slices.Equal(got, wantRecKeys) {
		t.Errorf("recommended_timeouts_ms keys = %v, want %v", got, wantRecKeys)
	}

	var r report
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatalf("%v in %s", err, out)
	}
	if exit != 0 || !r.OK || r.SchemaVersion != 2 || r.SDK != "argus-go" || r.Version != argus.Version || r.BaseURL != server.URL ||
		r.Latency == nil || r.Recommendation == nil || r.Recommendation.Connect != 300 || r.Recommendation.Eval != 500 || r.Recommendation.Events != 1000 {
		t.Errorf("exit status %d, report %+v", exit, r)
	}
}

func TestNoNetworkJSONReport(t *testing.T) {
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		argusStub(w, r)
	}))
	defer server.Close()
	secret := strings.Repeat("s3", 32)

	exit, out, _ := doctorOutput(t, environment("ARGUS_API_KEY", testKey, "ARGUS_HMAC_SECRET", secret),
		"--base-url", server.URL, "--no-network", "--json")
	if exit != 0 {
		t.Fatalf("exit status %d, want 0:\n%s", exit, out)
	}
	if n := requests.Load(); n != 0 {
		t.Fatalf("--no-network made %d HTTP requests, want 0", n)
	}

	var raw map[string]any
	if err := json.Unmarshal([]byte(out), &raw); err != nil {
		t.Fatalf("%v in %s", err, out)
	}
	wantTopKeys := []string{"base_url", "checks", "ok", "schema_version", "sdk", "version"}
	if got := sortedKeys(raw); !slices.Equal(got, wantTopKeys) {
		t.Errorf("top-level keys = %v, want %v", got, wantTopKeys)
	}
	if _, exists := raw["latency_ms"]; exists {
		t.Error("latency_ms must be omitted when --no-network is set")
	}
	if _, exists := raw["recommended_timeouts_ms"]; exists {
		t.Error("recommended_timeouts_ms must be omitted when --no-network is set")
	}
	assertSchemaV2Checks(t, raw["checks"])

	var r report
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatalf("%v in %s", err, out)
	}
	if r.SchemaVersion != 2 || r.SDK != "argus-go" || r.Version != argus.Version || r.BaseURL != server.URL || !r.OK {
		t.Errorf("report = %+v", r)
	}
	if r.Latency != nil || r.Recommendation != nil {
		t.Errorf("expected nil latency and recommendation, got %+v / %+v", r.Latency, r.Recommendation)
	}

	var gotIDs []string
	var networkCheck *check
	for i := range r.Checks {
		c := &r.Checks[i]
		gotIDs = append(gotIDs, c.ID)
		if c.ID == "network" {
			networkCheck = c
		}
	}
	wantIDs := []string{"runtime", "hmac", "hmac-secret", "config", "network"}
	if !slices.Equal(gotIDs, wantIDs) {
		t.Errorf("check IDs = %v, want %v", gotIDs, wantIDs)
	}
	if networkCheck == nil || networkCheck.Status != statusInfo || networkCheck.Message != "Network checks skipped (--no-network)." {
		t.Errorf("network check = %+v", networkCheck)
	}

	// Config validation still runs offline when --no-network is set.
	exit, invalidOut, _ := doctorOutput(t, environment("ARGUS_API_KEY", testKey),
		"--base-url", "http://example.com", "--no-network", "--json")
	if exit != 1 {
		t.Errorf("invalid base URL with --no-network: exit %d, want 1:\n%s", exit, invalidOut)
	}
	var invalidReport report
	if err := json.Unmarshal([]byte(invalidOut), &invalidReport); err != nil {
		t.Fatalf("%v in %s", err, invalidOut)
	}
	if invalidReport.SchemaVersion != 2 || invalidReport.SDK != "argus-go" || invalidReport.OK || invalidReport.BaseURL != "(invalid)" {
		t.Errorf("invalid report = %+v", invalidReport)
	}
	gotIDs = nil
	var invalidNetworkCheck *check
	for i := range invalidReport.Checks {
		c := &invalidReport.Checks[i]
		gotIDs = append(gotIDs, c.ID+":"+string(c.Status))
		if c.ID == "network" {
			invalidNetworkCheck = c
		}
	}
	if want := []string{"runtime:ok", "hmac:ok", "hmac-secret:info", "config:fail", "network:info"}; !slices.Equal(gotIDs, want) {
		t.Errorf("invalid report checks = %v, want %v", gotIDs, want)
	}
	if invalidNetworkCheck == nil || invalidNetworkCheck.Message != "Network checks skipped (--no-network)." {
		t.Errorf("invalid report network check = %+v", invalidNetworkCheck)
	}
}

func TestUsage(t *testing.T) {
	env := environment("ARGUS_API_KEY", testKey)
	if exit, out, _ := doctorOutput(t, env, "--version"); exit != 0 || out != "argus-doctor "+argus.Version+"\n" {
		t.Errorf("--version: %d %q", exit, out)
	}
	if exit, _, usage := doctorOutput(t, env, "--help"); exit != 0 || !strings.Contains(usage, "-base-url") || !strings.Contains(usage, "-no-network") {
		t.Errorf("--help: %d %q", exit, usage)
	}
	for _, args := range [][]string{{"--nope"}, {"--samples", "many"}, {"https://example.com"}} {
		if exit, _, _ := doctorOutput(t, env, args...); exit != 2 {
			t.Errorf("%v: exit status %d, want 2", args, exit)
		}
	}
}

func TestAssessClock(t *testing.T) {
	for skew, want := range map[time.Duration]status{
		0: statusOK, -90 * time.Second: statusOK, 3 * time.Minute: statusWarn, -5 * time.Minute: statusWarn,
		5*time.Minute + time.Second: statusFail, -time.Hour: statusFail,
	} {
		if got, message := assessClock(skew); got != want {
			t.Errorf("skew %s: %s (%s), want %s", skew, got, message, want)
		}
	}
}

func TestRecommend(t *testing.T) {
	for _, tc := range []struct {
		in   latency
		want recommendation
	}{
		{latency{5, 10, 3}, recommendation{300, 500, 1000}},
		{latency{150, 220, 70}, recommendation{300, 500, 1000}},
		{latency{430, 640, 210}, recommendation{650, 800, 1600}},
		{latency{20000, 30000, 9000}, recommendation{10000, 10000, 10000}},
	} {
		if got := recommend(tc.in); *got != tc.want {
			t.Errorf("recommend(%+v) = %+v, want %+v", tc.in, *got, tc.want)
		}
	}
}

func TestPercentile(t *testing.T) {
	values := make([]time.Duration, 20)
	for i := range values {
		values[i] = time.Duration(20 - i)
	}
	for percent, want := range map[float64]time.Duration{50: 10, 95: 19, 100: 20, 0: 1} {
		if got := percentile(values, percent); got != want {
			t.Errorf("p%v = %d, want %d", percent, got, want)
		}
	}
	if percentile(nil, 95) != 0 {
		t.Error("no samples")
	}
}

// TestServerTextIsMadeHarmless: an organization name comes from the server and must
// not be able to rewrite the operator's terminal.
func TestServerTextIsMadeHarmless(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testKey {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, `{"ip":"8.8.8.8","network":{"asn":64500,"organization":"Example\u001b]0;owned\u0007 Networks\u202e\nNext"},"degraded_signals":[]}`)
	}))
	defer server.Close()
	_, out, _ := doctorOutput(t, environment("ARGUS_API_KEY", testKey), "--base-url", server.URL, "--samples", "3")
	if !strings.Contains(out, "(AS64500 Example]0;owned Networks Next)") {
		t.Errorf("the organization is not shown safely:\n%q", out)
	}
	for _, unsafe := range []string{"\u001b", "\u0007", "\u202e"} {
		if strings.Contains(out, unsafe) {
			t.Errorf("%q reached the terminal:\n%q", unsafe, out)
		}
	}
}

func TestRedact(t *testing.T) {
	d := doctor{apiKey: " " + testKey + " ", hmacSecret: "s3cret"}
	err := errors.New("dial tcp: Bearer abc " + testKey + " s3cret +12025550100 +62 812-0000-0123 +683 1234 arg_live_12345678\x1b[2J\u202e\r\nend")
	got := d.redact(err)
	for _, leaked := range []string{testKey, "s3cret", "abc", "12025550100", "812-0000-0123", "683 1234", "arg_live_12345678", "\x1b", "\u202e", "\n"} {
		if strings.Contains(got, leaked) {
			t.Errorf("%q leaked in %q", leaked, got)
		}
	}
	if !strings.HasPrefix(got, "dial tcp: Bearer "+argus.Redacted) || !strings.HasSuffix(got, "end") {
		t.Errorf("redact = %q", got)
	}
	if got := d.redact(errors.New(strings.Repeat("x", 1000))); len(got) > 303 {
		t.Errorf("redact returned %d bytes", len(got))
	}
	if got := d.redact(nil); got != "no error" {
		t.Errorf("redact(nil) = %q", got)
	}

	// Overlapping configured secrets must be masked longest-first.
	dOverlap := doctor{apiKey: "s3cret", hmacSecret: "s3cret-and-more"}
	if got := dOverlap.redact(errors.New("bad s3cret-and-more")); got != "bad "+argus.Redacted {
		t.Errorf("overlapping secrets = %q, want %q", got, "bad "+argus.Redacted)
	}

	// Underscore-adjacent and URL-encoded arg_* tokens must be masked.
	for _, tc := range []struct{ in, want string }{
		{"prefix_arg_live_0123456789abcdef", "prefix_" + argus.Redacted},
		{"Bearer%20arg_live_0123456789abcdef", "Bearer%20" + argus.Redacted},
		{"token%3Darg_live_0123456789abcdef", "token%3D" + argus.Redacted},
	} {
		if got := d.redact(errors.New(tc.in)); got != tc.want {
			t.Errorf("redact(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// Mixed separators repeated to 24 KiB must stay linear-time.
	start := time.Now()
	for _, unit := range []string{"-1 ", "1 -", "(2026-12-11 "} {
		_ = d.redact(errors.New("a" + strings.Repeat(unit, (24<<10)/len(unit))))
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("doctor hostile redaction took %s, want linear time", elapsed)
	}

	// Date-shaped phones with invalid month/day must be redacted (matching SDK redactor).
	for _, tc := range []struct{ in, want string }{
		{"0812-34-56 7890", argus.Redacted},
		{"_0812-34-56 7890", "_" + argus.Redacted},
		{"tel\x07202-555-0100 " + strings.Repeat("a", 9000), "tel" + argus.Redacted + " " + strings.Repeat("a", 300-len("tel"+argus.Redacted+" ")) + "..."},
	} {
		if got := d.redact(errors.New(tc.in)); got != tc.want {
			t.Errorf("redact(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// Secret straddling 8 KiB inside an input shrinking below 300 B must not leak.
	straddle := strings.Repeat("1\x07", (8<<10)-4) + " s3\x07cret"
	if got := d.redact(errors.New(straddle)); strings.Contains(got, "s3c") {
		t.Errorf("straddling secret leaked in doctor redact: %q", got)
	}

	// Negative FP checks: diagnostic metadata must stay intact.
	for _, preserved := range []string{
		"dial tcp 127.0.0.1:41234 -> host:8080 after 1500ms",
		"no route to 203.0.113.42:443 or 2001:db8::1",
		"occurred_at 2026-12-20T12:00:00.000Z ruleset 2026-12-11.1",
		"ruleset_2026-12-11.1 snapshot_2026-12-20T12:00:00Z",
		"decision 019b8a14-c210-7d3e-8b1a-4f9e2c1108ab decision_019b1234-5678-7abc-8def-012345678901",
	} {
		if got := d.redact(errors.New(preserved)); got != preserved {
			t.Errorf("false positive redaction:\n in: %q\ngot: %q", preserved, got)
		}
	}
}

func TestBaseURLRedactedForDisplayOnlyWhileProbingRawEndpoint(t *testing.T) {
	const secretSegment = "arg_live_1234567890"
	var rawHits, otherHits atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/"+secretSegment+probePath {
			otherHits.Add(1)
			http.NotFound(w, r)
			return
		}
		rawHits.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+testKey {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, `{"ip":"8.8.8.8","network":{"asn":64500,"organization":"Example Networks"},"degraded_signals":[]}`)
	}))
	defer server.Close()

	rawURL := server.URL + "/" + secretSegment
	wantRedactedURL := server.URL + "/" + argus.Redacted

	// Text mode: probes must hit the raw endpoint while display output redacts BaseURL.
	exit, out, _ := doctorOutput(t, environment("ARGUS_API_KEY", testKey), "--base-url", rawURL, "--samples", "3")
	if exit != 0 {
		t.Fatalf("text mode exit = %d, want 0:\n%s", exit, out)
	}
	if strings.Contains(out, secretSegment) {
		t.Errorf("secret URL segment leaked in text output:\n%s", out)
	}
	if !strings.Contains(out, "Endpoint: "+wantRedactedURL) {
		t.Errorf("expected redacted endpoint %q in:\n%s", wantRedactedURL, out)
	}
	if rawHits.Load() == 0 || otherHits.Load() != 0 {
		t.Errorf("expected all probes on raw endpoint; rawHits=%d otherHits=%d", rawHits.Load(), otherHits.Load())
	}

	// JSON mode: base_url is redacted while probes still succeed against the raw endpoint.
	rawHits.Store(0)
	otherHits.Store(0)
	exit, jsonOut, _ := doctorOutput(t, environment("ARGUS_API_KEY", testKey), "--base-url", rawURL, "--samples", "3", "--json")
	if exit != 0 {
		t.Fatalf("json mode exit = %d, want 0:\n%s", exit, jsonOut)
	}
	if strings.Contains(jsonOut, secretSegment) {
		t.Errorf("secret URL segment leaked in JSON output:\n%s", jsonOut)
	}
	var r report
	if err := json.Unmarshal([]byte(jsonOut), &r); err != nil {
		t.Fatalf("%v in %s", err, jsonOut)
	}
	if !r.OK || r.BaseURL != wantRedactedURL {
		t.Errorf("report = %+v, want OK=true BaseURL=%q", r, wantRedactedURL)
	}
	if rawHits.Load() == 0 || otherHits.Load() != 0 {
		t.Errorf("expected all JSON probes on raw endpoint; rawHits=%d otherHits=%d", rawHits.Load(), otherHits.Load())
	}

	// Unreachable endpoint: failure message must also use the redacted BaseURL.
	server.Close()
	exit, failOut, _ := doctorOutput(t, environment("ARGUS_API_KEY", testKey), "--base-url", rawURL, "--samples", "3")
	if exit != 1 {
		t.Fatalf("unreachable exit = %d, want 1:\n%s", exit, failOut)
	}
	if strings.Contains(failOut, secretSegment) {
		t.Errorf("secret URL segment leaked in unreachable output:\n%s", failOut)
	}
	if !strings.Contains(failOut, "No usable answer from "+wantRedactedURL) {
		t.Errorf("expected redacted BaseURL in network failure:\n%s", failOut)
	}
}

func TestCheckClockPicksTheFastestSample(t *testing.T) {
	now := time.Now()
	// Durations whose difference does not fit in 32 bits.
	samples := []sample{
		{started: now, total: 10 * time.Second, serverTime: now.Add(-time.Hour)},
		{started: now, total: 10 * time.Millisecond, serverTime: now.Truncate(time.Second)},
		{started: now, total: 5 * time.Second, serverTime: now.Add(-time.Hour)},
	}
	var r report
	checkClock(&r, samples)
	if len(r.Checks) != 1 || r.Checks[0].Status != statusOK {
		t.Errorf("checks = %+v", r.Checks)
	}
}

func TestNetworkCheckWarnsWhenNoProbeReturns2xxOr401(t *testing.T) {
	handle := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
	}
	findNetworkCheck := func(t *testing.T, jsonOut string) check {
		t.Helper()
		var r report
		if err := json.Unmarshal([]byte(jsonOut), &r); err != nil {
			t.Fatalf("%v in %s", err, jsonOut)
		}
		for _, c := range r.Checks {
			if c.ID == "network" {
				return c
			}
		}
		t.Fatalf("missing network check in %+v", r.Checks)
		return check{}
	}

	t.Run("non-2xx/401 responses emit network warn", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			handler http.HandlerFunc
			wantMsg string
		}{
			{"404", handle(http.StatusNotFound), "none returned 2xx/401 (last HTTP 404)"},
			{"403", handle(http.StatusForbidden), "none returned 2xx/401 (last HTTP 403)"},
			{"301 redirect", func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "/elsewhere", http.StatusMovedPermanently)
			}, "none returned 2xx/401 (last HTTP 301)"},
			{"429", handle(http.StatusTooManyRequests), "none returned 2xx/401 (last HTTP 429)"},
			{"503", handle(http.StatusServiceUnavailable), "none returned 2xx/401 (last HTTP 503)"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				server := httptest.NewServer(tc.handler)
				defer server.Close()
				_, jsonOut, _ := doctorOutput(t, environment("ARGUS_API_KEY", testKey),
					"--base-url", server.URL, "--samples", "3", "--json")
				netCheck := findNetworkCheck(t, jsonOut)
				if netCheck.Status != statusWarn || !strings.Contains(netCheck.Message, tc.wantMsg) {
					t.Errorf("network check = %+v, want status=warn containing %q", netCheck, tc.wantMsg)
				}
			})
		}
	})

	t.Run("partial answers without 2xx/401 include both status and last error", func(t *testing.T) {
		var n atomic.Int64
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if n.Add(1) == 2 {
				panic(http.ErrAbortHandler)
			}
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer server.Close()
		_, jsonOut, _ := doctorOutput(t, environment("ARGUS_API_KEY", testKey),
			"--base-url", server.URL, "--samples", "3", "--json")
		netCheck := findNetworkCheck(t, jsonOut)
		if netCheck.Status != statusWarn ||
			!strings.Contains(netCheck.Message, "none returned 2xx/401 (last HTTP 503)") ||
			!strings.Contains(netCheck.Message, "last error:") {
			t.Errorf("network check = %+v, want status=warn with last HTTP 503 and last error", netCheck)
		}
	})

	t.Run("2xx or 401 probes emit network ok", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			handler http.HandlerFunc
			args    []string
		}{
			{"200 with valid key", argusStub, []string{"--api-key", testKey}},
			{"401 without key", argusStub, nil},
			{"401 with wrong key", argusStub, []string{"--api-key", "wrong"}},
			{"mixed 503 and 200", func() http.HandlerFunc {
				var n atomic.Int64
				return func(w http.ResponseWriter, r *http.Request) {
					if n.Add(1) <= 5 {
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
					argusStub(w, r)
				}
			}(), []string{"--api-key", testKey}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				server := httptest.NewServer(tc.handler)
				defer server.Close()
				args := append(slices.Clone(tc.args), "--base-url", server.URL, "--samples", "3", "--json")
				_, jsonOut, _ := doctorOutput(t, environment(), args...)
				netCheck := findNetworkCheck(t, jsonOut)
				if netCheck.Status != statusOK {
					t.Errorf("network check = %+v, want status=ok", netCheck)
				}
			})
		}
	})
}
