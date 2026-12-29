package main

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/panoptid/argus-go"
	"github.com/panoptid/argus-go/internal/redact"
	"github.com/panoptid/argus-go/internal/transport"
)

const (
	probeIP        = "8.8.8.8"
	probePath      = "/v1/netintel/" + probeIP
	connectTimeout = 5 * time.Second
	requestTimeout = argus.MaxTimeout
	pause          = 100 * time.Millisecond

	// maxClockSkew is the limit beyond which Argus rejects evaluations.
	maxClockSkew  = 5 * time.Minute
	warnClockSkew = 2 * time.Minute
)

type status string

const (
	statusOK   status = "ok"
	statusInfo status = "info"
	statusWarn status = "warn"
	statusFail status = "fail"
)

type check struct {
	ID      string `json:"id"`
	Status  status `json:"status"`
	Message string `json:"message"`
}

type report struct {
	SchemaVersion  int             `json:"schema_version"`
	SDK            string          `json:"sdk"`
	Version        string          `json:"version"`
	BaseURL        string          `json:"base_url"`
	OK             bool            `json:"ok"`
	Checks         []check         `json:"checks"`
	Latency        *latency        `json:"latency_ms,omitempty"`
	Recommendation *recommendation `json:"recommended_timeouts_ms,omitempty"`
}

// latency holds p95 values in milliseconds.
type latency struct {
	ColdConnectP95 int64 `json:"cold_connect_p95"`
	ColdTotalP95   int64 `json:"cold_total_p95"`
	KeepAliveP95   int64 `json:"keep_alive_p95"`
}

// recommendation holds timeouts in milliseconds.
type recommendation struct {
	Connect int64 `json:"connect_timeout"`
	Eval    int64 `json:"eval_timeout"`
	Events  int64 `json:"events_timeout"`
}

func (r *report) add(id string, s status, format string, args ...any) {
	r.Checks = append(r.Checks, check{id, s, fmt.Sprintf(format, args...)})
}

func (r *report) print(w io.Writer) {
	_, _ = fmt.Fprintf(w, "PanoptID Argus doctor (argus-go %s)\nEndpoint: %s\n\n", r.Version, r.BaseURL)
	labels := map[status]string{statusOK: "[ OK ]", statusInfo: "[INFO]", statusWarn: "[WARN]", statusFail: "[FAIL]"}
	count := map[status]int{}
	for _, c := range r.Checks {
		count[c.Status]++
		_, _ = fmt.Fprintf(w, "%s %-12s %s\n", labels[c.Status], c.ID, c.Message)
	}
	if t := r.Recommendation; t != nil {
		_, _ = fmt.Fprintf(w, "\nRecommended timeouts for this host:\n\n"+
			"\targus.Config{\n"+
			"\t\tConnectTimeout: %d * time.Millisecond,\n"+
			"\t\tEvalTimeout:    %d * time.Millisecond,\n"+
			"\t\tEventsTimeout:  %d * time.Millisecond,\n"+
			"\t}\n", t.Connect, t.Eval, t.Events)
	}
	result := "OK"
	if !r.OK {
		result = "FAILED"
	}
	_, _ = fmt.Fprintf(w, "\nResult: %s (%d failed, %d warnings)\n", result, count[statusFail], count[statusWarn])
}

type doctor struct {
	baseURL    string
	apiKey     string
	hmacSecret string
	samples    int
	noNetwork  bool

	tlsConfig *tls.Config // for tests
}

func (d *doctor) run(ctx context.Context) *report {
	r := &report{
		SchemaVersion: 2,
		SDK:           "argus-go",
		Version:       argus.Version,
		BaseURL:       d.baseURL,
	}
	r.add("runtime", statusOK, "%s %s/%s", runtime.Version(), runtime.GOOS, runtime.GOARCH)
	checkHashing(r)
	d.checkSecret(r)

	var endpoint string
	client, err := d.sdkClient()
	if err != nil {
		// A rejected URL may contain credentials: do not repeat it.
		r.BaseURL = "(invalid)"
		r.add("config", statusFail, "%v", err)
	} else {
		endpoint = client.Config().BaseURL
		r.BaseURL = d.redactText(endpoint, 0)
		r.add("config", statusOK, "The endpoint URL is acceptable.")
	}
	switch {
	case d.noNetwork:
		r.add("network", statusInfo, "Network checks skipped (--no-network).")
	case err == nil:
		d.checkNetwork(ctx, r, endpoint, client)
	}

	r.OK = !slices.ContainsFunc(r.Checks, func(c check) bool { return c.Status == statusFail })
	return r
}

// sdkClient builds a client the way an application does, with patient timeouts.
func (d *doctor) sdkClient() (*argus.Client, error) {
	cfg := argus.Config{
		BaseURL:         d.baseURL,
		APIKey:          d.apiKey,
		HMACSecret:      "not-used-by-read-only-calls",
		ConnectTimeout:  connectTimeout,
		EvalTimeout:     requestTimeout,
		NetIntelTimeout: requestTimeout,
	}
	if cfg.APIKey == "" {
		cfg.APIKey = "none"
	}
	return argus.New(cfg,
		argus.WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))),
		argus.WithHTTPClient(&http.Client{Transport: transport.New(connectTimeout, d.tlsConfig)}),
	)
}

// checkHashing verifies the golden vectors of the integration guide.
func checkHashing(r *report) {
	hasher, err := argus.NewEntityHasher("argus-example-hmac-secret-change-me", "v1")
	if err != nil {
		r.add("hmac", statusFail, "%v", err)
		return
	}
	for _, v := range []struct{ kind, got, want string }{
		{"phone", hasher.HashPhone("+12025550100"), "v1:06bf8ce17689765d9dde5877a7900c0b3206b4eec711bcad1ed93447e68e0ac5"},
		{"account", hasher.HashAccount("user_42@example.com"), "v1:cd271772dee1fafb508a3abb967eae72dd6d4171d15cb573327a8a9849e5280a"},
		{"device", hasher.HashDevice("dev-9f8e7d6c"), "v1:7dec0f52d9b95fb4ad69a735d617dea3776e6d5cb8b82d688014668d2cc80649"},
	} {
		if v.got != v.want {
			r.add("hmac", statusFail, "The %s test vector does not match the specification: hashing is broken on this host.", v.kind)
			return
		}
	}
	r.add("hmac", statusOK, "All three HMAC-SHA256 test vectors match the specification.")
}

func (d *doctor) checkSecret(r *report) {
	switch n := len(d.hmacSecret); {
	case n == 0:
		r.add("hmac-secret", statusInfo, "ARGUS_HMAC_SECRET is not set: secret not checked.")
	case strings.TrimSpace(d.hmacSecret) != d.hmacSecret:
		r.add("hmac-secret", statusWarn, "ARGUS_HMAC_SECRET starts or ends with whitespace, which is part of the secret and easily lost when copying it.")
	case n < 32:
		r.add("hmac-secret", statusWarn, "ARGUS_HMAC_SECRET has only %d bytes. Use at least 32 random bytes: openssl rand -hex 32", n)
	default:
		r.add("hmac-secret", statusOK, "ARGUS_HMAC_SECRET is set (%d bytes).", n)
	}
}

func (d *doctor) checkNetwork(ctx context.Context, r *report, endpoint string, client *argus.Client) {
	cold, lastErr := d.measure(ctx, endpoint, true)
	var warm []sample
	if len(cold) > 0 {
		var err error
		if warm, err = d.measure(ctx, endpoint, false); err != nil {
			lastErr = err
		}
	}
	answered, sent := len(cold)+len(warm), 2*d.samples
	if len(cold) == 0 || len(warm) == 0 {
		r.add("network", statusFail, "No usable answer from %s: %s", r.BaseURL, d.redact(lastErr))
		return
	}
	hasExpected := slices.ContainsFunc(cold, func(s sample) bool { return isExpectedProbeStatus(s.statusCode) }) ||
		slices.ContainsFunc(warm, func(s sample) bool { return isExpectedProbeStatus(s.statusCode) })
	switch {
	case answered < sent && !hasExpected:
		lastStatus := warm[len(warm)-1].statusCode
		r.add("network", statusWarn, "%d of %d requests were answered, but none returned 2xx/401 (last HTTP %d); last error: %s",
			answered, sent, lastStatus, d.redact(lastErr))
	case answered < sent:
		r.add("network", statusWarn, "%d of %d requests were answered; last error: %s", answered, sent, d.redact(lastErr))
	case !hasExpected:
		lastStatus := warm[len(warm)-1].statusCode
		r.add("network", statusWarn, "%d of %d requests were answered over %s, but none returned 2xx/401 (last HTTP %d).",
			answered, sent, warm[0].protocol, lastStatus)
	default:
		r.add("network", statusOK, "%d of %d requests were answered over %s.", answered, sent, warm[0].protocol)
	}

	connects := durations(cold, func(s sample) time.Duration { return s.connect })
	totals := durations(cold, func(s sample) time.Duration { return s.total })
	reused := durations(warm, func(s sample) time.Duration { return s.total })
	r.Latency = &latency{
		ColdConnectP95: ms(percentile(connects, 95)),
		ColdTotalP95:   ms(percentile(totals, 95)),
		KeepAliveP95:   ms(percentile(reused, 95)),
	}
	r.add("cold", statusInfo, "New connection: DNS+TCP+TLS p50 %d ms, p95 %d ms; whole request p50 %d ms, p95 %d ms.",
		ms(percentile(connects, 50)), r.Latency.ColdConnectP95, ms(percentile(totals, 50)), r.Latency.ColdTotalP95)
	r.add("keep-alive", statusInfo, "Pooled connection: whole request p50 %d ms, p95 %d ms. This is what most calls of a running service cost.",
		ms(percentile(reused, 50)), r.Latency.KeepAliveP95)
	r.Recommendation = recommend(*r.Latency)

	d.checkAPIKey(ctx, r, client)
	checkClock(r, warm)
}

// checkAPIKey calls the read-only intelligence route through the SDK itself.
func (d *doctor) checkAPIKey(ctx context.Context, r *report, client *argus.Client) {
	intel, err := client.NetIntel(ctx, probeIP)
	var failure *argus.Error
	errors.As(err, &failure)
	switch {
	case failure == nil:
		if d.apiKey == "" {
			r.add("api-key", statusWarn, "No API key was given, yet %s answered 200. Is this an Argus endpoint?", probePath)
			return
		}
		details := ""
		if intel.Network != nil {
			details = fmt.Sprintf(" (AS%d %s)", intel.Network.ASN, printable(intel.Network.Organization, 80))
		}
		r.add("api-key", statusOK, "API key accepted; %s answered%s.", probePath, details)
	case failure.StatusCode == http.StatusNotFound:
		r.add("api-key", statusFail, "%s answered 404: the base URL does not point at an Argus API.", probePath)
	case failure.StatusCode/100 == 3:
		r.add("api-key", statusFail, "The endpoint answers with a redirect, which the SDK refuses to follow. Use the final URL as base URL.")
	case d.apiKey == "" && failure.StatusCode == http.StatusUnauthorized:
		r.add("api-key", statusInfo, "No API key was given (ARGUS_API_KEY): key not checked. The endpoint asks for one, as expected.")
	case failure.StatusCode == http.StatusUnauthorized, failure.StatusCode == http.StatusForbidden:
		r.add("api-key", statusFail, "API key rejected with HTTP %d.", failure.StatusCode)
	case failure.StatusCode == http.StatusTooManyRequests:
		r.add("api-key", statusWarn, "Rate limited: key not verified. Try again with fewer --samples.")
	default:
		r.add("api-key", statusFail, "Key not verified: %s", d.redact(failure))
	}
}

// redact makes the text of an error fit for a report that may be shared: the
// credentials, bearer tokens, arg_* keys and phone-like digit runs are masked
// and the text is made printable.
func (d *doctor) redact(err error) string {
	if err == nil {
		return "no error"
	}
	return d.redactText(err.Error(), 300)
}

func (d *doctor) redactText(text string, limit int) string {
	return redact.New(strings.TrimSpace(d.apiKey), d.apiKey, d.hmacSecret)(text, limit)
}

func isExpectedProbeStatus(code int) bool {
	return (code >= 200 && code < 300) || code == http.StatusUnauthorized
}

// printable removes control and formatting characters, which could rewrite the
// terminal or reorder the text, from text sent by a server, and bounds its length
// to limit bytes.
func printable(text string, limit int) string {
	text = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case r == utf8.RuneError, unicode.IsControl(r), unicode.Is(unicode.Cf, r):
			return -1
		}
		return r
	}, strings.ToValidUTF8(text, ""))
	if len(text) > limit {
		text = strings.ToValidUTF8(text[:limit], "") + "..."
	}
	return text
}

func checkClock(r *report, samples []sample) {
	// The fastest exchange bounds the error of the estimate best.
	best := slices.MinFunc(samples, func(a, b sample) int { return cmp.Compare(a.total, b.total) })
	if best.serverTime.IsZero() {
		r.add("clock", statusWarn, "The server sent no Date header: clock skew not checked.")
		return
	}
	s, message := assessClock(best.skew())
	r.add("clock", s, "%s", message)
}

func assessClock(skew time.Duration) (status, string) {
	direction := "ahead of"
	if skew < 0 {
		direction = "behind"
	}
	text := fmt.Sprintf("This host is %s %s the Argus clock; the limit is 5 minutes.", skew.Abs().Round(time.Second), direction)
	switch {
	case skew.Abs() > maxClockSkew:
		return statusFail, text + " Every evaluation will be rejected (422) and fail open. Synchronize the clock (NTP)."
	case skew.Abs() > warnClockSkew:
		return statusWarn, text + " Synchronize the clock (NTP) before it drifts further."
	}
	return statusOK, text
}

// sample is one measured request.
type sample struct {
	started    time.Time
	connect    time.Duration // until the connection was usable: DNS, TCP and TLS
	total      time.Duration
	protocol   string
	statusCode int
	serverTime time.Time
}

// skew estimates how far the local clock is ahead of the server's. The Date header
// has a resolution of one second, hence the half second.
func (s sample) skew() time.Duration {
	return s.started.Add(s.total / 2).Sub(s.serverTime.Add(500 * time.Millisecond))
}

// measure sends d.samples requests, each on a new connection when cold, all on one
// connection otherwise. It returns the answered ones and the last error.
func (d *doctor) measure(ctx context.Context, baseURL string, cold bool) (samples []sample, lastErr error) {
	var client *http.Client
	renew := func() {
		if client != nil {
			client.CloseIdleConnections()
		}
		client = &http.Client{
			Transport:     transport.New(connectTimeout, d.tlsConfig),
			CheckRedirect: transport.RefuseRedirects,
			Timeout:       requestTimeout,
		}
	}
	renew()
	defer func() { client.CloseIdleConnections() }()

	if !cold {
		if _, err := d.probe(ctx, client, baseURL); err != nil { // opens the connection
			lastErr = err
		}
	}
	for i := range d.samples {
		if cold && i > 0 {
			renew()
		}
		s, err := d.probe(ctx, client, baseURL)
		if err != nil {
			lastErr = err
			if len(samples) == 0 && i == 2 {
				return nil, lastErr // unreachable: do not wait for every timeout
			}
		} else {
			samples = append(samples, s)
		}
		select {
		case <-ctx.Done():
			return samples, ctx.Err()
		case <-time.After(pause):
		}
	}
	return samples, lastErr
}

func (d *doctor) probe(ctx context.Context, client *http.Client, baseURL string) (sample, error) {
	s := sample{started: time.Now()}
	var mu sync.Mutex
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) {
		mu.Lock()
		defer mu.Unlock()
		s.connect = time.Since(s.started)
	}})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+probePath, nil)
	if err != nil {
		return sample{}, errors.New("the request could not be built")
	}
	if d.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(d.apiKey))
	}
	req.Header.Set("User-Agent", "argus-doctor/"+argus.Version)
	resp, err := client.Do(req)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return sample{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if _, err := io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20)); err != nil {
		return sample{}, err
	}

	mu.Lock()
	defer mu.Unlock()
	s.total = time.Since(s.started)
	s.statusCode = resp.StatusCode
	s.protocol = resp.Proto
	if resp.TLS != nil {
		s.protocol += " and " + tls.VersionName(resp.TLS.Version)
	}
	s.serverTime, _ = http.ParseTime(resp.Header.Get("Date"))
	return s, nil
}

func durations(samples []sample, value func(sample) time.Duration) []time.Duration {
	out := make([]time.Duration, len(samples))
	for i, s := range samples {
		out[i] = value(s)
	}
	return out
}

// percentile returns the nearest-rank percentile of values.
func percentile(values []time.Duration, percent float64) time.Duration {
	if len(values) == 0 {
		return 0
	}
	sorted := slices.Clone(values)
	slices.Sort(sorted)
	rank := int(math.Ceil(percent / 100 * float64(len(sorted))))
	return sorted[min(max(rank, 1), len(sorted))-1]
}

func ms(d time.Duration) int64 { return int64(math.Ceil(float64(d) / float64(time.Millisecond))) }

// recommend derives timeouts from p95 latencies: half as much again for a connection
// set-up and for a pooled request, and enough for a whole cold request, so that
// the calls that replace a pooled connection do not fail open. Values are rounded up
// to 50 ms and never fall below the SDK defaults.
func recommend(l latency) *recommendation {
	bounded := func(candidates ...float64) int64 {
		rounded := math.Ceil(slices.Max(candidates)/50) * 50
		return int64(min(rounded, float64(argus.MaxTimeout.Milliseconds())))
	}
	connect := bounded(float64(argus.DefaultConnectTimeout.Milliseconds()), 1.5*float64(l.ColdConnectP95))
	eval := bounded(float64(argus.DefaultEvalTimeout.Milliseconds()), float64(connect),
		1.5*float64(l.KeepAliveP95), 1.2*float64(l.ColdTotalP95))
	events := bounded(float64(argus.DefaultEventsTimeout.Milliseconds()), 2*float64(eval))
	return &recommendation{Connect: connect, Eval: eval, Events: events}
}
