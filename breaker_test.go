package argus

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var (
	allow = reply(200, allowBody)
	fail  = reply(503, ``)
)

func (f *fixture) evaluate() Decision {
	return f.EvaluateOTPSend(context.Background(), EvaluateInput{IP: testIP})
}

// expect evaluates once and checks the reason and whether the server was reached.
func (f *fixture) expect(t *testing.T, reason Reason, reached bool) {
	t.Helper()
	before := f.server.count()
	d := f.evaluate()
	if d.FailOpenReason != reason {
		t.Fatalf("reason = %q, want %q (%v)", d.FailOpenReason, reason, d.Err)
	}
	if got := f.server.count() > before; got != reached {
		t.Fatalf("server reached = %v, want %v", got, reached)
	}
}

func TestBreakerOpensAfterConsecutiveFailures(t *testing.T) {
	f := newFixture(t, fail, nil)
	for range 5 {
		f.expect(t, "http_503", true)
	}
	f.expect(t, ReasonBreakerOpen, false)
	f.expect(t, ReasonBreakerOpen, false)
	if d := f.evaluate(); !errors.Is(d.Err, ErrBreakerOpen) || !d.Allowed() || !d.Degraded {
		t.Errorf("decision = %+v", d)
	}

	if n := f.logs.count(slog.LevelWarn, "circuit breaker opened"); n != 1 {
		t.Errorf("%d records about the breaker opening", n)
	}
	if n := f.logs.count(slog.LevelWarn, "circuit breaker is open"); n != 1 {
		t.Errorf("skipped calls must be reported once per open period, got %d", n)
	}

	f.clock.Advance(14 * time.Second)
	f.expect(t, ReasonBreakerOpen, false)
	f.server.respond(allow)
	f.clock.Advance(time.Second)
	f.expect(t, "", true)
	f.expect(t, "", true)

	// Closed for good: it takes the full threshold to open again.
	f.server.respond(fail)
	for range 5 {
		f.expect(t, "http_503", true)
	}
	f.expect(t, ReasonBreakerOpen, false)
}

func TestBreakerCountsOnlyConsecutiveFailures(t *testing.T) {
	f := newFixture(t, fail, func(c *Config) { c.BreakerFailureThreshold = 2 })
	for range 4 {
		f.server.respond(fail)
		f.expect(t, "http_503", true)
		f.server.respond(allow)
		f.expect(t, "", true)
	}
	// A rejected request proves that Argus is up.
	f.server.respond(fail)
	f.expect(t, "http_503", true)
	f.server.respond(reply(422, ``))
	f.expect(t, "http_422", true)
	f.server.respond(fail)
	f.expect(t, "http_503", true)
	// Failures further apart than the window are unrelated.
	f.clock.Advance(breakerFailureWindow)
	f.expect(t, "http_503", true)
	f.expect(t, "http_503", true)
	f.expect(t, ReasonBreakerOpen, false)
}

// TestBreakerSuccessInFlightClearsFailures covers busy clients, where a success often
// belongs to a call that was admitted before the failure it has to clear.
func TestBreakerSuccessInFlightClearsFailures(t *testing.T) {
	f := newFixture(t, fail, func(c *Config) { c.BreakerFailureThreshold = 2 })
	arrived, release := make(chan struct{}), make(chan struct{})
	f.server.respond(func(w http.ResponseWriter, r *http.Request) {
		close(arrived)
		<-release
		allow(w, r)
	})
	slow := make(chan Decision)
	go func() { slow <- f.evaluate() }()
	<-arrived

	f.server.respond(fail)
	f.expect(t, "http_503", true)
	close(release)
	if d := <-slow; d.FailOpen {
		t.Fatal(d.Err)
	}
	f.expect(t, "http_503", true)
	f.expect(t, "http_503", true)
	f.expect(t, ReasonBreakerOpen, false)
}

func TestBreakerFailedProbeOpensAgain(t *testing.T) {
	f := newFixture(t, fail, nil)
	for range 5 {
		f.evaluate()
	}
	for range 3 {
		f.clock.Advance(DefaultBreakerOpenDuration)
		f.expect(t, "http_503", true)
		f.expect(t, ReasonBreakerOpen, false)
	}
}

func TestBreakerSendsOneProbeAtATime(t *testing.T) {
	f := newFixture(t, fail, nil)
	for range 5 {
		f.evaluate()
	}
	arrived, release := make(chan struct{}, 100), make(chan struct{})
	f.server.respond(func(w http.ResponseWriter, r *http.Request) {
		arrived <- struct{}{}
		select {
		case <-release:
			allow(w, r)
		case <-r.Context().Done():
		}
	})
	f.clock.Advance(DefaultBreakerOpenDuration)

	probe := make(chan Decision)
	go func() { probe <- f.evaluate() }()
	<-arrived
	for range 10 {
		f.expect(t, ReasonBreakerOpen, false)
	}
	close(release)
	if d := <-probe; d.FailOpen {
		t.Fatalf("probe: %v", d.Err)
	}
	f.server.respond(allow)
	f.expect(t, "", true)
}

func TestBreakerAbandonedProbeFreesTheSlot(t *testing.T) {
	f := newFixture(t, fail, nil)
	for range 5 {
		f.evaluate()
	}
	f.clock.Advance(DefaultBreakerOpenDuration)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if d := f.EvaluateOTPSend(ctx, EvaluateInput{IP: testIP}); d.FailOpenReason != ReasonCanceled {
		t.Fatalf("reason = %s", d.FailOpenReason)
	}
	f.server.respond(allow)
	f.expect(t, "", true)
}

func TestBreakerOpensImmediatelyOnMisconfiguration(t *testing.T) {
	for _, status := range []int{401, 403, 404} {
		f := newFixture(t, reply(status, ``), nil)
		f.evaluate()
		f.expect(t, ReasonBreakerOpen, false)
		if f.logs.count(slog.LevelError, "MISCONFIGURATION") != 1 {
			t.Errorf("%d must be logged as an error: %s", status, f.logs)
		}
		f.clock.Advance(DefaultBreakerOpenDuration)
		f.server.respond(allow)
		f.expect(t, "", true)
		f.expect(t, "", true)
	}
}

func TestBreakerHonoursRetryAfter(t *testing.T) {
	now := newFakeClock().Now()
	for name, tc := range map[string]struct {
		header string
		want   time.Duration
	}{
		"delta seconds":    {"30", 30 * time.Second},
		"HTTP date":        {now.Add(90 * time.Second).Format(http.TimeFormat), 90 * time.Second},
		"absent":           {"", time.Second},
		"zero":             {"0", time.Second},
		"negative":         {"-5", time.Second},
		"garbage":          {"soon", time.Second},
		"date in the past": {now.Add(-time.Hour).Format(http.TimeFormat), time.Second},
		"absurdly long":    {"86400", maxRetryAfter},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, reply(429, ``, "Retry-After", tc.header), nil)
			f.expect(t, ReasonRateLimited, true)
			f.server.respond(allow)
			f.clock.Advance(tc.want - time.Millisecond)
			f.expect(t, ReasonBreakerOpen, false)
			f.clock.Advance(time.Millisecond)
			f.expect(t, "", true)
		})
	}
}

func TestBreakerOpenPeriodIsNeverShortened(t *testing.T) {
	clock := newFakeClock()
	store := newMemoryBreakerStore(clock)
	ctx := context.Background()
	open := func(d time.Duration) {
		_ = store.Open(ctx, "k", BreakerState{Failures: 5, OpenUntil: clock.Now().Add(d)}, d+time.Minute)
	}
	open(5 * time.Minute)
	open(15 * time.Second)
	clock.Advance(4 * time.Minute)
	if state, _ := store.Load(ctx, "k"); !clock.Now().Before(state.OpenUntil) {
		t.Errorf("state = %+v at %s", state, clock.Now())
	}
	_ = store.ClearFailures(ctx, "k")
	if state, _ := store.Load(ctx, "k"); state.Failures != 0 || !clock.Now().Before(state.OpenUntil) {
		t.Errorf("clearing failures must not close an open breaker: %+v", state)
	}
	if state, _ := store.Load(ctx, "other"); state != (BreakerState{}) {
		t.Errorf("keys are not isolated: %+v", state)
	}
}

func TestBreakerCoversEvaluateAndEvents(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, fail, nil)
	for range 5 {
		if r := f.RecordOTPVerify(ctx, testDecisionID); r.Reason != "http_503" || r.Skipped {
			t.Fatalf("outcome = %+v", r)
		}
	}
	f.expect(t, ReasonBreakerOpen, false)
	if r := f.RecordOTPVerify(ctx, testDecisionID); !r.Skipped || r.Reason != ReasonBreakerOpen || !errors.Is(r.Err, ErrBreakerOpen) {
		t.Errorf("outcome = %+v", r)
	}
	if _, err := f.NetIntel(ctx, testIP); !errors.Is(err, ErrBreakerOpen) {
		t.Errorf("NetIntel: %v", err)
	}
}

func TestBreakerAndCallerContext(t *testing.T) {
	hang := func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }

	t.Run("users who leave do not open it", func(t *testing.T) {
		f := newFixture(t, hang, func(c *Config) { c.BreakerFailureThreshold = 1 })
		for range 3 {
			ctx, cancel := context.WithCancel(context.Background())
			time.AfterFunc(10*time.Millisecond, cancel)
			if d := f.EvaluateOTPSend(ctx, EvaluateInput{IP: testIP}); d.FailOpenReason != ReasonCanceled {
				t.Fatalf("reason = %s", d.FailOpenReason)
			}
		}
	})
	t.Run("an outage behind a slightly shorter deadline opens it", func(t *testing.T) {
		f := newFixture(t, hang, func(c *Config) {
			c.BreakerFailureThreshold = 1
			c.EvalTimeout = 100 * time.Millisecond
		})
		ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
		defer cancel()
		if d := f.EvaluateOTPSend(ctx, EvaluateInput{IP: testIP}); d.FailOpenReason != ReasonTransportError {
			t.Fatalf("reason = %s", d.FailOpenReason)
		}
		f.expect(t, ReasonBreakerOpen, false)
	})
}

// sharedStore is a minimal stand-in for a Redis-backed store.
type sharedStore struct {
	*memoryBreakerStore
	loads, clears atomic.Int64
	keys          sync.Map
	ctxErr        atomic.Value
}

func (s *sharedStore) Load(ctx context.Context, key string) (BreakerState, error) {
	s.loads.Add(1)
	s.keys.Store(key, true)
	return s.memoryBreakerStore.Load(ctx, key)
}

func (s *sharedStore) ClearFailures(ctx context.Context, key string) error {
	s.clears.Add(1)
	return s.memoryBreakerStore.ClearFailures(ctx, key)
}

func (s *sharedStore) AddFailure(ctx context.Context, key string, ttl time.Duration) (int, error) {
	if err := ctx.Err(); err != nil {
		s.ctxErr.Store(err)
		return 0, err
	}
	return s.memoryBreakerStore.AddFailure(ctx, key, ttl)
}

func TestBreakerStoreIsShared(t *testing.T) {
	clock := newFakeClock()
	store := &sharedStore{memoryBreakerStore: newMemoryBreakerStore(clock)}
	server := newStubServer(t, fail)
	newClient := func(apiKey string) *fixture {
		cfg := testConfig(server.URL)
		cfg.APIKey = apiKey
		logs := &logBuffer{}
		c, err := New(cfg, WithBreakerStore(store), WithClock(clock), WithLogger(logs.logger()))
		if err != nil {
			t.Fatal(err)
		}
		return &fixture{Client: c, server: server, logs: logs, clock: clock}
	}
	a, b, otherKey := newClient("key-a"), newClient("key-a"), newClient("key-b")

	for range 3 {
		a.expect(t, "http_503", true)
	}
	for range 2 {
		b.expect(t, "http_503", true)
	}
	a.expect(t, ReasonBreakerOpen, false)
	b.expect(t, ReasonBreakerOpen, false)
	otherKey.expect(t, "http_503", true)

	server.respond(allow)
	clock.Advance(DefaultBreakerOpenDuration)
	b.expect(t, "", true)
	a.expect(t, "", true)
	store.keys.Range(func(key, _ any) bool {
		assertNoLeaks(t, key.(string))
		return true
	})

	// Healthy traffic costs one store operation per call, not two.
	a.evaluate()
	loads, clears := store.loads.Load(), store.clears.Load()
	for range 10 {
		a.evaluate()
	}
	if store.loads.Load()-loads != 10 || store.clears.Load() != clears {
		t.Errorf("10 healthy calls made %d loads and %d clears", store.loads.Load()-loads, store.clears.Load()-clears)
	}
}

func TestBreakerRecordsTimeoutsAfterTheContextExpired(t *testing.T) {
	store := &sharedStore{memoryBreakerStore: newMemoryBreakerStore(systemClock{})}
	f := newFixture(t, func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }, func(c *Config) {
		c.EvalTimeout, c.BreakerFailureThreshold = 100*time.Millisecond, 1
	}, WithBreakerStore(store))
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	if d := f.EvaluateOTPSend(ctx, EvaluateInput{IP: testIP}); d.FailOpenReason != ReasonTransportError {
		t.Fatalf("reason = %s", d.FailOpenReason)
	}
	if err := store.ctxErr.Load(); err != nil {
		t.Errorf("the store was called with a dead context: %v", err)
	}
	f.expect(t, ReasonBreakerOpen, false)
}

// brokenStore fails in every possible way.
type brokenStore struct{ mode string }

func (s brokenStore) fail(ctx context.Context) error {
	switch s.mode {
	case "panic":
		panic("store " + testAPIKey)
	case "hang":
		<-ctx.Done()
		return ctx.Err()
	}
	return errors.New("cache is down: AUTH " + testAPIKey)
}
func (s brokenStore) Load(ctx context.Context, _ string) (BreakerState, error) {
	return BreakerState{OpenUntil: time.Now().Add(time.Hour)}, s.fail(ctx)
}
func (s brokenStore) AddFailure(ctx context.Context, _ string, _ time.Duration) (int, error) {
	return 99, s.fail(ctx)
}
func (s brokenStore) ClearFailures(ctx context.Context, _ string) error { return s.fail(ctx) }
func (s brokenStore) Open(ctx context.Context, _ string, _ BreakerState, _ time.Duration) error {
	return s.fail(ctx)
}

func TestBrokenBreakerStoreNeverStopsEvaluations(t *testing.T) {
	for _, mode := range []string{"error", "panic", "hang"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t, allow, nil, WithBreakerStore(brokenStore{mode}))
			started := time.Now()
			for range 3 {
				f.expect(t, "", true)
			}
			f.server.respond(fail)
			f.expect(t, "http_503", true)
			if elapsed := time.Since(started); elapsed > 3*time.Second {
				t.Errorf("a broken store cost %s", elapsed)
			}
			if n := f.logs.count(slog.LevelWarn, "breaker store failed"); n != 1 {
				t.Errorf("a failing store must be reported once, got %d", n)
			}
			assertNoLeaks(t, f.logs.String())
		})
	}
}

func TestBreakerConcurrentUse(t *testing.T) {
	var failing atomic.Bool
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if failing.Load() {
			fail(w, r)
			return
		}
		allow(w, r)
	}, nil)
	var wg sync.WaitGroup
	for worker := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 50 {
				if worker == 0 {
					failing.Store(i%10 > 4)
					f.clock.Advance(time.Second)
				}
				if d := f.evaluate(); !d.Allowed() {
					t.Errorf("decision = %+v", d)
				}
			}
		}()
	}
	wg.Wait()
	failing.Store(false)
	f.clock.Advance(time.Hour)
	f.expect(t, "", true)
}
