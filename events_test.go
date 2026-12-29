package argus

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const acceptedBody = `{"accepted":true,"deduplicated":false}`

func TestRecordOutcomes(t *testing.T) {
	f := newFixture(t, reply(202, acceptedBody), nil)
	ctx := context.Background()
	for want, record := range map[string]func(context.Context, string) EventOutcomeResult{
		"otp.verify":               f.RecordOTPVerify,
		"otp.send_failed":          f.RecordOTPSendFailed,
		"auth.login_succeeded":     f.RecordLoginSucceeded,
		"auth.login_failed":        f.RecordLoginFailed,
		"feedback.fraud_confirmed": f.RecordFraudConfirmed,
		"feedback.false_positive":  f.RecordFalsePositive,
	} {
		if r := record(ctx, testDecisionID); r != (EventOutcomeResult{Accepted: true}) {
			t.Errorf("%s: %+v", want, r)
		}
		req := f.server.last(t)
		if req.Method != http.MethodPost || req.URI != "/v1/events" || req.Header.Get("Authorization") != "Bearer "+testAPIKey {
			t.Errorf("%s: %s %s %v", want, req.Method, req.URI, req.Header)
		}
		wantBody := `{"decision_id":"` + testDecisionID + `","event_type":"` + want + `","occurred_at":"2026-12-20T12:00:00.000Z"}`
		if req.Body != wantBody {
			t.Errorf("body = %s, want %s", req.Body, wantBody)
		}
		if _, sent := req.Header["Idempotency-Key"]; sent {
			t.Error("the replay marker must not reach the wire")
		}
	}
}

func TestRecordOutcomeResult(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
		want    EventOutcomeResult
	}{
		{"deduplicated", reply(202, `{"accepted":true,"deduplicated":true}`), EventOutcomeResult{Accepted: true, Deduplicated: true}},
		{"not accepted", reply(202, `{"accepted":false,"deduplicated":false}`), EventOutcomeResult{}},
		{"garbage", reply(202, `ok`), EventOutcomeResult{Reason: ReasonInvalidResponse}},
		{"wrong status", reply(200, acceptedBody), EventOutcomeResult{Reason: "http_200"}},
		{"422", reply(422, `{"title":"Validation Failed"}`), EventOutcomeResult{Reason: "http_422"}},
		{"429", reply(429, ``), EventOutcomeResult{Reason: ReasonRateLimited}},
		{"504", reply(504, ``), EventOutcomeResult{Reason: "http_504"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, tc.handler, nil)
			r := f.RecordOTPVerify(ctx, testDecisionID)
			if (r.Err != nil) != (tc.want.Reason != "") {
				t.Errorf("Err = %v", r.Err)
			}
			r.Err = nil
			if r != tc.want {
				t.Errorf("got %+v, want %+v", r, tc.want)
			}
		})
	}
}

func TestRecordOutcomeValidatesBeforeSending(t *testing.T) {
	f := newFixture(t, reply(202, acceptedBody), nil)
	ctx := context.Background()
	for _, tc := range []struct {
		name, id string
		outcome  OutcomeType
		reason   Reason
		warnings int
	}{
		{"fail-open decision", "", OutcomeOTPVerify, ReasonMissingDecisionID, 0},
		{"blank", "  ", OutcomeOTPVerify, ReasonMissingDecisionID, 0},
		{"UUID version 4", "9b2f1c3e-5a7d-4e8f-9a1b-2c3d4e5f6a7b", OutcomeOTPVerify, ReasonInvalidDecisionID, 1},
		{"wrong variant", "019b8a14-c210-7d3e-cb1a-4f9e2c1108ab", OutcomeOTPVerify, ReasonInvalidDecisionID, 1},
		{"no dashes", strings.ReplaceAll(testDecisionID, "-", ""), OutcomeOTPVerify, ReasonInvalidDecisionID, 1},
		{"braces", "{" + testDecisionID + "}", OutcomeOTPVerify, ReasonInvalidDecisionID, 1},
		{"trailing text", testDecisionID + "\nx", OutcomeOTPVerify, ReasonInvalidDecisionID, 1},
		{"unknown outcome", testDecisionID, "otp.verified", ReasonInvalidEventType, 1},
	} {
		before := f.logs.count(slog.LevelWarn, "")
		r := f.RecordOutcome(ctx, OutcomeInput{DecisionID: tc.id, Type: tc.outcome})
		if r.Accepted || !r.Skipped || r.Reason != tc.reason || r.Err == nil {
			t.Errorf("%s: %+v", tc.name, r)
		}
		if n := f.logs.count(slog.LevelWarn, "") - before; n != tc.warnings {
			t.Errorf("%s: %d warnings, want %d", tc.name, n, tc.warnings)
		}
	}
	if n := f.server.count(); n != 0 {
		t.Fatalf("%d requests were sent", n)
	}

	// Some databases return UUIDs in upper case; the canonical form is sent.
	if r := f.RecordOTPVerify(ctx, " "+strings.ToUpper(testDecisionID)+" "); !r.Accepted {
		t.Errorf("upper-case id: %+v", r)
	}
	if !strings.Contains(f.server.last(t).Body, testDecisionID) {
		t.Errorf("body = %s", f.server.last(t).Body)
	}
}

func TestRecordOutcomeUsesTheEventsTimeout(t *testing.T) {
	f := newFixture(t, func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }, func(c *Config) {
		c.EvalTimeout, c.EventsTimeout = 10*time.Second, 40*time.Millisecond
	})
	started := time.Now()
	if r := f.RecordOTPVerify(context.Background(), testDecisionID); r.Reason != ReasonTransportError {
		t.Errorf("outcome = %+v", r)
	}
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Errorf("took %s", elapsed)
	}
}

func TestRecordOutcomeAsync(t *testing.T) {
	release := make(chan struct{})
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		<-release
		reply(202, acceptedBody)(w, r)
	}, func(c *Config) { c.MaxAsyncOutcomes = 2 })

	in := OutcomeInput{DecisionID: testDecisionID, Type: OutcomeOTPVerify}
	ctx, cancel := context.WithCancel(context.Background())
	started := time.Now()
	for i := range 2 {
		if !f.RecordOutcomeAsync(ctx, in) {
			t.Fatalf("outcome %d must be queued", i+1)
		}
	}
	if f.RecordOutcomeAsync(ctx, in) {
		t.Error("the limit is not enforced")
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Errorf("RecordOutcomeAsync blocked for %s", elapsed)
	}
	if f.logs.count(slog.LevelWarn, "outcome report lost") != 1 || f.DroppedOutcomes() != 1 {
		t.Errorf("a dropped outcome must be logged and counted: %d, %s", f.DroppedOutcomes(), f.logs)
	}
	cancel()                     // the HTTP handler has returned
	f.clock.Advance(time.Minute) // and the reports run later

	expired, stop := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer stop()
	if err := f.Shutdown(expired); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Shutdown with reports in flight: %v", err)
	}
	close(release)
	if err := f.Shutdown(context.Background()); err != nil {
		t.Errorf("Shutdown: %v", err)
	}
	if n := f.server.count(); n != 2 {
		t.Errorf("%d outcomes arrived, want 2", n)
	}
	if body := f.server.last(t).Body; !strings.Contains(body, "2026-12-20T12:00:00.000Z") {
		t.Errorf("occurred_at must be the time of the call: %s", body)
	}
	if f.RecordOutcomeAsync(context.Background(), in) {
		t.Error("outcome accepted after Shutdown")
	}
	//nolint:staticcheck // deliberately wrong
	if f.RecordOutcomeAsync(nil, in) {
		t.Error("outcome accepted after Shutdown")
	}
	if n := f.DroppedOutcomes(); n != 3 {
		t.Errorf("DroppedOutcomes = %d, want 3", n)
	}
	if f.RecordOutcomeAsync(context.Background(), OutcomeInput{Type: OutcomeOTPVerify}) || f.DroppedOutcomes() != 3 {
		t.Error("an outcome without a decision id is not lost: there is nothing to report")
	}
	if r := f.RecordOutcome(context.Background(), in); !r.Accepted {
		t.Errorf("synchronous calls must keep working after Shutdown: %+v", r)
	}
	//nolint:staticcheck // deliberately wrong
	if err := f.Shutdown(nil); err != nil {
		t.Errorf("Shutdown(nil): %v", err)
	}
}

func TestRecordOutcomeAsyncRetriesOnce(t *testing.T) {
	in := OutcomeInput{DecisionID: testDecisionID, Type: OutcomeOTPVerify}
	hang := func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }
	for _, tc := range []struct {
		name     string
		handlers []http.HandlerFunc // by request; the last one repeats
		requests int
		dropped  int64
		reason   string
	}{
		{"timeout, then delivered", []http.HandlerFunc{hang, reply(202, acceptedBody)}, 2, 0, ""},
		{"timeout twice", []http.HandlerFunc{hang}, 2, 1, `"reason":"transport_error"`},
		{"5xx is not retried", []http.HandlerFunc{reply(503, ``)}, 1, 1, `"reason":"http_503"`},
		{"422 is not retried", []http.HandlerFunc{reply(422, `{"title":"Validation Failed"}`)}, 1, 1, `"reason":"http_422"`},
		{"not accepted is not lost", []http.HandlerFunc{reply(202, `{"accepted":false}`)}, 1, 0, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int64
			f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
				n := int(requests.Add(1))
				tc.handlers[min(n, len(tc.handlers))-1](w, r)
			}, func(c *Config) { c.EventsTimeout = 100 * time.Millisecond })
			if !f.RecordOutcomeAsync(context.Background(), in) {
				t.Fatal("not queued")
			}
			if err := f.Shutdown(context.Background()); err != nil {
				t.Fatal(err)
			}
			if n := f.server.count(); n != tc.requests {
				t.Errorf("%d requests, want %d", n, tc.requests)
			}
			if n := f.DroppedOutcomes(); n != tc.dropped {
				t.Errorf("DroppedOutcomes = %d, want %d", n, tc.dropped)
			}
			if tc.reason != "" && f.logs.count(slog.LevelWarn, tc.reason) == 0 {
				t.Errorf("no record with %s: %s", tc.reason, f.logs)
			}
		})
	}

	t.Run("not while the breaker is open", func(t *testing.T) {
		f := newFixture(t, hang, func(c *Config) {
			c.EventsTimeout, c.BreakerFailureThreshold = 100*time.Millisecond, 1
		})
		f.RecordOutcomeAsync(context.Background(), in)
		waitFor(t, func() bool { return f.DroppedOutcomes() == 1 })
		f.RecordOutcomeAsync(context.Background(), in)
		if err := f.Shutdown(context.Background()); err != nil {
			t.Fatal(err)
		}
		if n := f.server.count(); n != 1 {
			t.Errorf("%d requests reached the server, want 1", n)
		}
		if n := f.DroppedOutcomes(); n != 2 || f.logs.count(slog.LevelWarn, "outcome report lost") != 1 {
			t.Errorf("DroppedOutcomes = %d, want 2: %s", n, f.logs)
		}
	})
}

func TestDroppedOutcomesAreLoggedRateLimited(t *testing.T) {
	f := newFixture(t, fail, func(c *Config) { c.BreakerFailureThreshold = 1 })
	in := OutcomeInput{DecisionID: testDecisionID, Type: OutcomeOTPVerify}
	f.RecordOTPVerify(context.Background(), testDecisionID) // opens the breaker
	for range 5 {
		f.RecordOutcomeAsync(context.Background(), in)
	}
	waitFor(t, func() bool { return f.DroppedOutcomes() == 5 })
	if n := f.logs.count(slog.LevelWarn, "outcome report lost"); n != 1 {
		t.Errorf("%d records about lost outcomes, want 1", n)
	}
	f.clock.Advance(rateLimitInterval)
	f.RecordOutcomeAsync(context.Background(), in)
	waitFor(t, func() bool { return f.logs.count(slog.LevelWarn, `"suppressed":4`) == 1 })
	if err := f.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := (*Client)(nil).DroppedOutcomes(); n != 0 {
		t.Errorf("nil client: %d", n)
	}
}

type panickingClock struct{}

func (panickingClock) Now() time.Time { panic("clock " + testPhone) }

func TestRecordOutcomeAsyncSurvivesAPanickingClock(t *testing.T) {
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/events" {
			reply(202, acceptedBody)(w, r)
			return
		}
		allow(w, r)
	}, nil, WithClock(panickingClock{}))
	if !f.RecordOutcomeAsync(context.Background(), OutcomeInput{DecisionID: testDecisionID, Type: OutcomeOTPVerify}) {
		t.Fatal("not queued")
	}
	if err := f.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := f.server.count(); n != 1 {
		t.Errorf("%d outcomes arrived", n)
	}
	if d := f.evaluate(); d.FailOpen {
		t.Errorf("evaluation: %v", d.Err)
	}
	if n := f.logs.count(slog.LevelError, "Clock panicked"); n != 1 {
		t.Errorf("the panic must be logged once, got %d", n)
	}
	assertNoLeaks(t, f.logs.String())
}

// TestOutcomeSurvivesAClosedKeepAliveConnection covers the race every pooled client
// has: the server closes an idle connection just as the client reuses it.
func TestOutcomeSurvivesAClosedKeepAliveConnection(t *testing.T) {
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 2 {
			// The connection dies without an answer to the second request on it.
			panic(http.ErrAbortHandler)
		}
		reply(202, acceptedBody)(w, r)
	}))
	defer server.Close()
	c, err := New(testConfig(server.URL), WithLogger((&logBuffer{}).logger()))
	if err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		if r := c.RecordOTPVerify(context.Background(), testDecisionID); !r.Accepted {
			t.Errorf("outcome %d: %+v", i+1, r)
		}
	}
	if n := requests.Load(); n != 3 {
		t.Errorf("%d requests, want 3 (one replay)", n)
	}
}

func TestRecordOutcomeAsyncRejectsBlankDecisionIDWithoutConsumingSlot(t *testing.T) {
	arrived := make(chan struct{}, 1)
	release := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})

	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case arrived <- struct{}{}:
		default:
		}
		select {
		case <-release:
			reply(202, acceptedBody)(w, r)
		case <-r.Context().Done():
		}
	}, func(c *Config) { c.MaxAsyncOutcomes = 1 })

	ctx := context.Background()
	for _, blank := range []string{"", " ", "\t\r\n"} {
		if f.RecordOutcomeAsync(ctx, OutcomeInput{DecisionID: blank, Type: OutcomeOTPVerify}) {
			t.Errorf("RecordOutcomeAsync(%q) = true, want false", blank)
		}
	}
	if got := len(f.asyncSlots); got != 0 {
		t.Errorf("asyncSlots occupied = %d, want 0", got)
	}
	if got := f.DroppedOutcomes(); got != 0 {
		t.Errorf("DroppedOutcomes = %d, want 0", got)
	}
	if got := f.logs.count(slog.LevelWarn, ""); got != 0 {
		t.Errorf("warning logs = %d, want 0: %s", got, f.logs)
	}

	// The single queue slot must still be available for a real outcome.
	if !f.RecordOutcomeAsync(ctx, OutcomeInput{DecisionID: testDecisionID, Type: OutcomeOTPVerify}) {
		t.Fatal("real outcome was not queued after blank DecisionID calls")
	}
	<-arrived

	// While the queue is full, blank DecisionID calls still return false without
	// logging or incrementing DroppedOutcomes.
	if f.RecordOutcomeAsync(ctx, OutcomeInput{DecisionID: "   ", Type: OutcomeOTPVerify}) {
		t.Error("blank DecisionID queued while queue is full")
	}
	if got := f.DroppedOutcomes(); got != 0 {
		t.Errorf("DroppedOutcomes while full = %d, want 0", got)
	}
	if got := f.logs.count(slog.LevelWarn, ""); got != 0 {
		t.Errorf("warning logs while full = %d, want 0: %s", got, f.logs)
	}

	close(release)
	if err := f.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if got := f.server.count(); got != 1 {
		t.Errorf("requests sent = %d, want 1", got)
	}
	if got := f.DroppedOutcomes(); got != 0 {
		t.Errorf("final DroppedOutcomes = %d, want 0", got)
	}
}
