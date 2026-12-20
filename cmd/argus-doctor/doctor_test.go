package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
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

func TestJSONReport(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(argusStub))
	defer server.Close()
	exit, out, _ := doctorOutput(t, environment("ARGUS_API_KEY", testKey), "--base-url", server.URL, "--samples", "3", "--json")
	var r report
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatalf("%v in %s", err, out)
	}
	if exit != 0 || !r.OK || r.Version != argus.Version || r.Latency == nil || r.Recommendation == nil || r.Recommendation.Eval != 500 {
		t.Errorf("exit status %d, report %+v", exit, r)
	}
}

func TestUsage(t *testing.T) {
	env := environment("ARGUS_API_KEY", testKey)
	if exit, out, _ := doctorOutput(t, env, "--version"); exit != 0 || out != "argus-doctor "+argus.Version+"\n" {
		t.Errorf("--version: %d %q", exit, out)
	}
	if exit, _, usage := doctorOutput(t, env, "--help"); exit != 0 || !strings.Contains(usage, "-base-url") {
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
