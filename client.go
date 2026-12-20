package argus

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/panoptid/argus-go/internal/transport"
)

const maxResponseBytes = 1 << 20

// Client talks to one Argus endpoint. Build it with [New], share one instance
// across the process and call [Client.Shutdown] before exiting. It is safe for
// concurrent use.
//
// A nil *Client is valid and behaves like a disabled one.
type Client struct {
	cfg        Config // normalized, with the secrets masked
	normalizer PhoneNormalizer
	clock      Clock
	log        *logger
	breaker    *breaker
	hasher     *EntityHasher // nil only when disabled without a secret
	// authorize captures the API key in a closure, out of reach of debug printers.
	authorize func(http.Header)

	http *http.Client
	// ownsTransport is false with WithHTTPClient: the pool is not ours to manage.
	ownsTransport bool
	// staleConns asks the next request to retire idle connections, after a pooled
	// connection swallowed a request.
	staleConns atomic.Bool

	asyncSlots chan struct{}
	asyncMu    sync.Mutex // guards asyncDone and asyncGroup.Add
	asyncDone  bool
	asyncGroup sync.WaitGroup
}

// New returns a client for cfg. It makes no network call. The only errors are
// configuration errors, all of which wrap [ErrInvalidConfig].
func New(cfg Config, opts ...Option) (*Client, error) {
	cfg, err := cfg.normalized()
	if err != nil {
		return nil, err
	}
	var o options
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	if o.clock == nil {
		o.clock = systemClock{}
	}
	if o.logger == nil {
		o.logger = slog.Default()
	}
	if o.phoneNormalizer == nil {
		o.phoneNormalizer = DefaultPhoneNormalizer{}
	}
	if o.breakerStore == nil {
		o.breakerStore = newMemoryBreakerStore(o.clock)
	}

	c := &Client{
		normalizer: o.phoneNormalizer,
		clock:      o.clock,
		log:        &logger{slog: o.logger, redact: newRedactor(cfg.APIKey, cfg.HMACSecret)},
		asyncSlots: make(chan struct{}, cfg.MaxAsyncOutcomes),
	}
	c.breaker = &breaker{
		store:     o.breakerStore,
		key:       breakerKey(cfg.BaseURL, cfg.APIKey),
		threshold: cfg.BreakerFailureThreshold,
		openFor:   cfg.BreakerOpenDuration,
		clock:     o.clock,
		log:       c.log,
	}
	if cfg.HMACSecret != "" {
		if c.hasher, err = NewEntityHasher(cfg.HMACSecret, cfg.HMACKeyVersion); err != nil && !cfg.Disabled {
			return nil, err
		}
	}
	authorization := "Bearer " + cfg.APIKey
	c.authorize = func(h http.Header) { h.Set("Authorization", authorization) }

	if o.httpClient != nil {
		custom := *o.httpClient
		c.http = &custom
	} else {
		c.http = &http.Client{Transport: transport.New(cfg.ConnectTimeout, nil)}
		c.ownsTransport = true
	}
	c.http.CheckRedirect = transport.RefuseRedirects

	c.cfg = Config(cfg.redacted())
	return c, nil
}

// Config returns the effective configuration, after defaults and clamping, with
// the secrets masked.
func (c *Client) Config() Config {
	if c == nil {
		return Config{Disabled: true}
	}
	return c.cfg
}

// NormalizePhone converts raw to strict E.164 with the configured normalizer.
// countryISO is the country of a number in national format; when empty,
// Config.DefaultCountryISO applies.
func (c *Client) NormalizePhone(raw, countryISO string) (e164 string, ok bool) {
	if c == nil {
		return "", false
	}
	defer func() {
		if r := recover(); r != nil {
			c.logPanic(context.Background(), "phone normalizer", r)
			e164, ok = "", false
		}
	}()
	iso, valid := parseCountryISO(countryISO)
	if !valid {
		iso = c.cfg.DefaultCountryISO
	}
	e164, ok = c.normalizer.NormalizePhone(raw, iso)
	if !ok || !isE164(e164) {
		return "", false
	}
	return e164, true
}

// Shutdown stops accepting asynchronous outcomes, waits until those in flight are
// delivered or ctx is done, and closes idle connections. Call it once while the
// process is stopping.
func (c *Client) Shutdown(ctx context.Context) error {
	if c == nil {
		return nil
	}
	c.asyncMu.Lock()
	c.asyncDone = true
	c.asyncMu.Unlock()

	if c.ownsTransport {
		defer c.http.CloseIdleConnections()
	}
	drained := make(chan struct{})
	go func() {
		c.asyncGroup.Wait()
		close(drained)
	}()
	select {
	case <-drained:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *Client) disabled() bool { return c == nil || c.cfg.Disabled }

// call is one HTTP exchange with Argus.
type call struct {
	op      string // value of Error.Op
	subject string // event type, for logs
	method  string
	path    string
	header  http.Header
	body    any // encoded as JSON when not nil
	timeout time.Duration
	status  int // expected status
	out     any // decoded from the response
	valid   func() bool
}

// guarded performs an authenticated call under the circuit breaker, updates the
// breaker and logs any failure.
func (c *Client) guarded(ctx context.Context, r call) *Error {
	permit, ok := c.breaker.admit(ctx)
	if !ok {
		return newError(r.op, ReasonBreakerOpen, ErrBreakerOpen)
	}
	defer permit.release()

	if r.header == nil {
		r.header = make(http.Header, 5)
	}
	c.authorize(r.header)
	failure, retryAfter := c.exchange(ctx, r)
	if failure == nil {
		permit.succeeded(ctx)
		return nil
	}

	attrs := []slog.Attr{slog.String("op", r.op), slog.String("reason", string(failure.Reason))}
	if r.subject != "" {
		attrs = append(attrs, slog.String("event_type", r.subject))
	}
	if failure.StatusCode != 0 {
		attrs = append(attrs, slog.Int("status", failure.StatusCode))
	}
	if failure.detail != "" {
		attrs = append(attrs, slog.String("error", failure.detail))
	}

	status := failure.StatusCode
	switch {
	case failure.Reason == ReasonCanceled:
		level := slog.LevelDebug // the user went away
		if errors.Is(failure, context.DeadlineExceeded) {
			level = slog.LevelWarn // the caller's deadline is too short to ever succeed
		}
		c.log.log(ctx, level, "argus: call ended by the caller's context, failing open", attrs...)

	case status == http.StatusUnauthorized, status == http.StatusForbidden, status == http.StatusNotFound:
		permit.open(ctx, c.cfg.BreakerOpenDuration)
		attrs = append(attrs, slog.Duration("open_for", c.cfg.BreakerOpenDuration))
		c.log.log(ctx, slog.LevelError,
			"argus: MISCONFIGURATION, Argus rejected the API key or the BaseURL is wrong; every call fails open until this is fixed", attrs...)

	case status == http.StatusTooManyRequests:
		permit.open(ctx, retryAfter)
		attrs = append(attrs, slog.Duration("open_for", retryAfter))
		c.log.log(ctx, slog.LevelWarn, "argus: rate limited, failing open", attrs...)

	case status >= 400 && status < 500:
		// Argus is healthy and refused this particular request: an integration bug
		// or a clock problem, worth an error record but no open breaker.
		permit.succeeded(ctx)
		message := "argus: request rejected, failing open"
		if failure.Problem.has("occurred_at", "out_of_range") {
			message = "argus: request rejected because the clock of this host is off; synchronize it (NTP) and run argus-doctor"
		}
		c.log.log(ctx, slog.LevelError, message, attrs...)

	default:
		permit.failed(ctx)
		c.log.log(ctx, slog.LevelWarn, "argus: no usable answer, failing open", attrs...)
	}
	return failure
}

// exchange performs r within its timeout and decodes the response into r.out. On a
// 429 it also returns how long to back off.
func (c *Client) exchange(parent context.Context, r call) (failure *Error, retryAfter time.Duration) {
	ctx, cancel := context.WithTimeout(parent, r.timeout)
	defer cancel()

	started := time.Now()
	status, header, body, err := c.roundTrip(ctx, r)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err // the URL may contain an IP address
		}
		reason := ReasonTransportError
		if callerGaveUp(parent, time.Since(started), r.timeout) {
			reason = ReasonCanceled
		}
		return &Error{Op: r.op, Reason: reason, Err: err, detail: c.log.redact(err.Error())}, 0
	}

	if status == r.status {
		if json.Unmarshal(body, r.out) != nil || !r.valid() {
			failure = newError(r.op, ReasonInvalidResponse, ErrInvalidResponse)
			failure.StatusCode = status
			return failure, 0
		}
		return nil, 0
	}

	failure = &Error{Op: r.op, Reason: Reason("http_" + strconv.Itoa(status)), StatusCode: status}
	if status == http.StatusTooManyRequests {
		failure.Reason = ReasonRateLimited
		retryAfter = parseRetryAfter(header.Get("Retry-After"), c.clock.Now())
	}
	var problem Problem
	if json.Unmarshal(body, &problem) == nil && problem.Title != "" {
		failure.Problem = &problem
		failure.detail = c.log.redact(problem.describe())
	} else if status >= 300 && status < 400 {
		failure.detail = "redirect refused; check BaseURL"
	}
	return failure, retryAfter
}

// roundTrip sends r and reads the whole response.
func (c *Client) roundTrip(ctx context.Context, r call) (int, http.Header, []byte, error) {
	if c.ownsTransport && c.staleConns.CompareAndSwap(true, false) {
		c.http.CloseIdleConnections()
	}

	var payload io.Reader
	if r.body != nil {
		encoded, err := json.Marshal(r.body)
		if err != nil {
			return 0, nil, nil, err
		}
		payload = bytes.NewReader(encoded)
	}
	var reused atomic.Bool
	traced := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) { reused.Store(info.Reused) },
	})
	req, err := http.NewRequestWithContext(traced, r.method, c.cfg.BaseURL+r.path, payload)
	if err != nil {
		return 0, nil, nil, err
	}
	if r.header != nil {
		req.Header = r.header
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	status, header, body, err := c.receive(req)
	if reused.Load() && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		c.staleConns.Store(true)
	}
	return status, header, body, err
}

func (c *Client) receive(req *http.Request) (int, http.Header, []byte, error) {
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return 0, nil, nil, err
	}
	return resp.StatusCode, resp.Header, body, nil
}

// callerGaveUp reports whether the caller's own context, not the endpoint, is to
// blame for a failed call. A caller deadline that left Argus at least half of the
// configured timeout does count against Argus; otherwise an outage behind short
// deadlines would never open the breaker.
func callerGaveUp(parent context.Context, elapsed, timeout time.Duration) bool {
	switch err := parent.Err(); {
	case err == nil:
		return false
	case errors.Is(err, context.DeadlineExceeded):
		return elapsed < timeout/2
	default:
		return true
	}
}

// parseRetryAfter reads delta seconds or an HTTP date, bounded to 1s..5min.
func parseRetryAfter(value string, now time.Time) time.Duration {
	value = strings.TrimSpace(value)
	var d time.Duration
	if seconds, err := strconv.ParseUint(value, 10, 31); err == nil {
		d = time.Duration(seconds) * time.Second
	} else if at, err := http.ParseTime(value); err == nil {
		d = at.Sub(now)
	}
	return min(max(d, time.Second), maxRetryAfter)
}

// parseIP parses a textual address for the wire: canonical form, no zone, with
// IPv4-mapped IPv6 addresses reduced to IPv4.
func parseIP(raw string) (string, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || addr.Zone() != "" {
		return "", false
	}
	return addr.Unmap().String(), true
}

func (c *Client) logPanic(ctx context.Context, where string, r any) {
	// The panic value is left out: it may quote request data.
	c.log.log(ctx, slog.LevelError, "argus: recovered from a panic, failing open",
		slog.String("in", where), slog.String("type", fmt.Sprintf("%T", r)), slog.String("stack", string(debug.Stack())))
}

// recovered converts a recovered panic into an Error. Call it as
// recovered(ctx, op, recover()) from a deferred function.
func (c *Client) recovered(ctx context.Context, op string, r any) *Error {
	if r == nil {
		return nil
	}
	c.logPanic(ctx, op, r)
	return newError(op, ReasonInternalError, ErrPanic)
}
