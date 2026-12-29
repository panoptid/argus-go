package argus

import (
	"context"
	"errors"
	"fmt"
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

func TestBreakerOpensOnRepeatedMisconfiguration(t *testing.T) {
	for _, status := range []int{401, 403, 404} {
		reason := Reason(fmt.Sprintf("http_%d", status))
		f := newFixture(t, reply(status, ``), nil)
		f.expect(t, reason, true)
		f.expect(t, reason, true)
		f.expect(t, ReasonBreakerOpen, false)
		if n := f.logs.count(slog.LevelError, "MISCONFIGURATION"); n != 2 {
			t.Errorf("every %d must be logged as an error, got %d: %s", status, n, f.logs)
		}
		if n := f.logs.count(slog.LevelError, "open_for"); n != 1 {
			t.Errorf("%d records say the breaker opened", n)
		}
		f.clock.Advance(DefaultBreakerOpenDuration)
		f.server.respond(allow)
		f.expect(t, "", true)
		f.expect(t, "", true)
	}

	t.Run("a stray rejection never opens it", func(t *testing.T) {
		f := newFixture(t, allow, nil)
		for range 3 {
			f.server.respond(reply(403, ``))
			f.expect(t, "http_403", true)
			f.server.respond(allow)
			f.expect(t, "", true)
		}
		// Failures further apart than the window are unrelated as well.
		f.server.respond(reply(403, ``))
		f.expect(t, "http_403", true)
		f.clock.Advance(breakerFailureWindow)
		f.expect(t, "http_403", true)
		if n := f.logs.count(slog.LevelError, "MISCONFIGURATION"); n != 5 {
			t.Errorf("%d error records, want 5", n)
		}
	})
	t.Run("threshold", func(t *testing.T) {
		f := newFixture(t, reply(401, ``), func(c *Config) { c.BreakerMisconfigurationThreshold = 1 })
		f.expect(t, "http_401", true)
		f.expect(t, ReasonBreakerOpen, false)
	})
	t.Run("a probe that is rejected opens it again at once", func(t *testing.T) {
		f := newFixture(t, fail, nil)
		for range 5 {
			f.evaluate()
		}
		f.clock.Advance(DefaultBreakerOpenDuration)
		f.server.respond(reply(401, ``))
		f.expect(t, "http_401", true)
		f.expect(t, ReasonBreakerOpen, false)
	})
}

func TestBreakerHonoursRetryAfter(t *testing.T) {
	now := newFakeClock().Now()
	for name, tc := range map[string]struct {
		header      string
		want, limit time.Duration
	}{
		"delta seconds":    {"20", 20 * time.Second, 0},
		"HTTP date":        {now.Add(25 * time.Second).Format(http.TimeFormat), 25 * time.Second, 0},
		"absent":           {"", time.Second, 0},
		"zero":             {"0", time.Second, 0},
		"negative":         {"-5", time.Second, 0},
		"garbage":          {"soon", time.Second, 0},
		"date in the past": {now.Add(-time.Hour).Format(http.TimeFormat), time.Second, 0},
		"above the cap":    {"90", DefaultBreakerMaxRetryAfter, 0},
		"HTTP date late":   {now.Add(time.Hour).Format(http.TimeFormat), DefaultBreakerMaxRetryAfter, 0},
		"absurdly long":    {"86400", DefaultBreakerMaxRetryAfter, 0},
		"configured cap":   {"90", 90 * time.Second, 2 * time.Minute},
		"hard cap":         {"86400", maxRetryAfter, time.Hour},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, reply(429, ``, "Retry-After", tc.header), func(c *Config) { c.BreakerMaxRetryAfter = tc.limit })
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

// TestBreakerIsolatesRoutes covers an outage of one route: healthy outcome reports
// and NetIntel calls must not keep the breaker of evaluations closed, nor the other
// way round.
func TestBreakerIsolatesRoutes(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/evaluate":
			fail(w, r)
		case "/v1/events":
			reply(202, acceptedBody)(w, r)
		default:
			reply(200, `{"ip":"`+testIP+`"}`)(w, r)
		}
	}, nil)
	for range 5 {
		f.expect(t, "http_503", true)
		if r := f.RecordOTPVerify(ctx, testDecisionID); !r.Accepted {
			t.Fatalf("outcome = %+v", r)
		}
		if _, err := f.NetIntel(ctx, testIP); err != nil {
			t.Fatalf("NetIntel: %v", err)
		}
	}
	f.expect(t, ReasonBreakerOpen, false)
	if r := f.RecordOTPVerify(ctx, testDecisionID); !r.Accepted {
		t.Errorf("outcome reports must keep working: %+v", r)
	}
	if _, err := f.NetIntel(ctx, testIP); err != nil {
		t.Errorf("NetIntel must keep working: %v", err)
	}

	g := newFixture(t, fail, nil)
	for range 5 {
		if r := g.RecordOTPVerify(ctx, testDecisionID); r.Reason != "http_503" || r.Skipped {
			t.Fatalf("outcome = %+v", r)
		}
	}
	if r := g.RecordOTPVerify(ctx, testDecisionID); !r.Skipped || r.Reason != ReasonBreakerOpen || !errors.Is(r.Err, ErrBreakerOpen) {
		t.Errorf("outcome = %+v", r)
	}
	g.expect(t, "http_503", true)
	if _, err := g.NetIntel(ctx, testIP); errors.Is(err, ErrBreakerOpen) {
		t.Errorf("NetIntel: %v", err)
	}
	if n := g.logs.count(slog.LevelWarn, `"op":"events"`); n == 0 {
		t.Errorf("breaker records must name the route: %s", g.logs)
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
	// The call had no time left to wait for the store; the failure is shared in
	// the background.
	key := f.breakers[routeEvaluate].key
	waitFor(t, func() bool {
		state, _ := store.memoryBreakerStore.Load(context.Background(), key)
		return state.Failures > 0
	})
	if err := store.ctxErr.Load(); err != nil {
		t.Errorf("the store was called with a dead context: %v", err)
	}
	f.expect(t, ReasonBreakerOpen, false)
}

// waitFor polls condition for up to five seconds.
func waitFor(t *testing.T, condition func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !condition(); {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in time")
		}
		time.Sleep(5 * time.Millisecond)
	}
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

// hungStore never returns from an operation, whatever its context says, until
// release is closed.
type hungStore struct {
	release chan struct{}
	once    sync.Once
	entered atomic.Int64
}

func newHungStore(t *testing.T) *hungStore {
	s := &hungStore{release: make(chan struct{})}
	t.Cleanup(s.unblock)
	return s
}

func (s *hungStore) unblock() { s.once.Do(func() { close(s.release) }) }

func (s *hungStore) hang() {
	s.entered.Add(1)
	<-s.release
}
func (s *hungStore) Load(context.Context, string) (BreakerState, error) {
	s.hang()
	return BreakerState{}, nil
}
func (s *hungStore) AddFailure(context.Context, string, time.Duration) (int, error) {
	s.hang()
	return 0, nil
}
func (s *hungStore) ClearFailures(context.Context, string) error { s.hang(); return nil }
func (s *hungStore) Open(context.Context, string, BreakerState, time.Duration) error {
	s.hang()
	return nil
}

// TestHungBreakerStoreNeverDelaysCalls: a shared store that ignores its context must
// not make a call outlast its timeout or the caller's deadline, and the breaker
// must keep working without it.
func TestHungBreakerStoreNeverDelaysCalls(t *testing.T) {
	const timeout, slack = 200 * time.Millisecond, 150 * time.Millisecond
	hang := func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }
	timed := func(call func()) time.Duration {
		started := time.Now()
		call()
		return time.Since(started)
	}

	t.Run("healthy endpoint", func(t *testing.T) {
		store := newHungStore(t)
		f := newFixture(t, allow, func(c *Config) { c.EvalTimeout = timeout }, WithBreakerStore(store))
		for i := range 5 {
			var d Decision
			if elapsed := timed(func() { d = f.evaluate() }); elapsed > timeout+slack {
				t.Errorf("call %d took %s", i, elapsed)
			}
			if d.FailOpen {
				t.Errorf("call %d failed open: %v", i, d.Err)
			}
		}
		if n := store.entered.Load(); n > 3 {
			t.Errorf("a hung store was asked %d times", n)
		}
		if n := f.logs.count(slog.LevelWarn, "breaker store failed"); n != 1 {
			t.Errorf("a hung store must be reported once, got %d: %s", n, f.logs)
		}
	})
	t.Run("endpoint down", func(t *testing.T) {
		store := newHungStore(t)
		f := newFixture(t, hang, func(c *Config) {
			c.EvalTimeout, c.BreakerFailureThreshold = timeout, 2
		}, WithBreakerStore(store))
		for range 2 {
			var d Decision
			if elapsed := timed(func() { d = f.evaluate() }); elapsed > timeout+slack {
				t.Errorf("took %s", elapsed)
			}
			if d.FailOpenReason != ReasonTransportError {
				t.Fatalf("reason = %s", d.FailOpenReason)
			}
		}
		// The failures were counted in process memory.
		f.expect(t, ReasonBreakerOpen, false)
	})
	t.Run("caller deadline", func(t *testing.T) {
		store := newHungStore(t)
		f := newFixture(t, hang, nil, WithBreakerStore(store))
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
		defer cancel()
		if elapsed := timed(func() { f.EvaluateOTPSend(ctx, EvaluateInput{IP: testIP}) }); elapsed > 60*time.Millisecond+slack {
			t.Errorf("took %s", elapsed)
		}
		if elapsed := timed(func() { f.RecordOTPVerify(ctx, testDecisionID) }); elapsed > slack {
			t.Errorf("an outcome report after the deadline took %s", elapsed)
		}
	})
	t.Run("one retry per cool-down", func(t *testing.T) {
		store := newHungStore(t)
		f := newFixture(t, allow, func(c *Config) { c.EvalTimeout = timeout }, WithBreakerStore(store))
		f.evaluate()
		waitFor(t, func() bool { return f.breakers[routeEvaluate].shared.abandoned.Load() == 1 })
		for range 10 {
			f.evaluate()
		}
		before := store.entered.Load()
		f.clock.Advance(breakerStoreCooldown)
		for range 10 {
			f.evaluate()
		}
		if n := store.entered.Load() - before; n != 1 {
			t.Errorf("after the cool-down the store was asked %d times, want 1", n)
		}
	})
}

func TestAbandonedStoreOperationsAreBounded(t *testing.T) {
	store := newHungStore(t)
	clock := newFakeClock()
	shared := &sharedBreakerStore{store: store, clock: clock, log: &logger{slog: (&logBuffer{}).logger(), redact: newRedactor()}}
	for i := range maxAbandonedStoreOps + 3 {
		clock.Advance(breakerStoreCooldown)
		err := shared.run(context.Background(), time.Millisecond, func(ctx context.Context) error {
			_, err := store.Load(ctx, "k")
			return err
		})
		if err == nil {
			t.Fatal("a hung operation succeeded")
		}
		waitFor(t, func() bool { return shared.abandoned.Load() == int64(min(i+1, maxAbandonedStoreOps)) })
	}
	if n := store.entered.Load(); n != maxAbandonedStoreOps {
		t.Errorf("%d operations were started, want %d", n, maxAbandonedStoreOps)
	}
	store.unblock()
	waitFor(t, func() bool { return shared.abandoned.Load() == 0 })
}

// flakyStore fails while down is set.
type flakyStore struct {
	*memoryBreakerStore
	down atomic.Bool
}

func (s *flakyStore) err() error {
	if s.down.Load() {
		return errors.New("connection refused")
	}
	return nil
}
func (s *flakyStore) Load(ctx context.Context, key string) (BreakerState, error) {
	if err := s.err(); err != nil {
		return BreakerState{}, err
	}
	return s.memoryBreakerStore.Load(ctx, key)
}
func (s *flakyStore) AddFailure(ctx context.Context, key string, ttl time.Duration) (int, error) {
	if err := s.err(); err != nil {
		return 0, err
	}
	return s.memoryBreakerStore.AddFailure(ctx, key, ttl)
}

func TestBreakerStoreIsUsedAgainAfterItRecovers(t *testing.T) {
	clock := newFakeClock()
	store := &flakyStore{memoryBreakerStore: newMemoryBreakerStore(clock)}
	server := newStubServer(t, fail)
	newClient := func() *fixture {
		logs := &logBuffer{}
		c, err := New(testConfig(server.URL), WithBreakerStore(store), WithClock(clock), WithLogger(logs.logger()))
		if err != nil {
			t.Fatal(err)
		}
		return &fixture{Client: c, server: server, logs: logs, clock: clock}
	}
	a, b := newClient(), newClient()

	store.down.Store(true)
	a.expect(t, "http_503", true)
	store.down.Store(false)
	for range 3 {
		a.expect(t, "http_503", true) // still cooling down: counted by a alone
	}
	b.expect(t, "http_503", true)
	b.expect(t, "http_503", true)
	clock.Advance(breakerStoreCooldown)
	a.expect(t, "http_503", true) // a's fifth failure opens its own breaker, the shared count is 3
	a.expect(t, ReasonBreakerOpen, false)
	b.expect(t, "http_503", true)
	b.expect(t, "http_503", true) // the shared count reaches five, b's own is four
	b.expect(t, ReasonBreakerOpen, false)
	if n := a.logs.count(slog.LevelInfo, "breaker store works again"); n != 1 {
		t.Errorf("the recovery must be logged once, got %d: %s", n, a.logs)
	}
}

// mutableSharedStore lets tests overwrite or clear a key's state directly,
// simulating corrupt entries, key expiry, or replacement in an external cache.
type mutableSharedStore struct {
	mu      sync.Mutex
	entries map[string]BreakerState
}

func newMutableSharedStore() *mutableSharedStore {
	return &mutableSharedStore{entries: make(map[string]BreakerState)}
}

func (s *mutableSharedStore) set(key string, state BreakerState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries[key] = state
}

func (s *mutableSharedStore) delete(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.entries, key)
}

func (s *mutableSharedStore) Load(_ context.Context, key string) (BreakerState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.entries[key], nil
}

func (s *mutableSharedStore) AddFailure(_ context.Context, key string, _ time.Duration) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.entries[key]
	st.Failures++
	s.entries[key] = st
	return st.Failures, nil
}

func (s *mutableSharedStore) ClearFailures(_ context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.entries[key]
	st.Failures = 0
	s.entries[key] = st
	return nil
}

func (s *mutableSharedStore) Open(_ context.Context, key string, state BreakerState, _ time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.entries[key]
	st.Failures = state.Failures
	if state.OpenUntil.After(st.OpenUntil) {
		st.OpenUntil = state.OpenUntil
	}
	s.entries[key] = st
	return nil
}

func TestBreakerClampsFarFutureRemoteOpenUntil(t *testing.T) {
	t.Run("clamps +30d to 1h without sliding and closes cleanly after probe", func(t *testing.T) {
		clock := newFakeClock()
		store := &sharedStore{memoryBreakerStore: newMemoryBreakerStore(clock)}
		f := newFixture(t, allow, nil, WithBreakerStore(store), WithClock(clock))
		f.clock = clock

		key := f.breakers[routeEvaluate].key
		farFuture := clock.Now().Add(30 * 24 * time.Hour)
		_ = store.Open(context.Background(), key, BreakerState{
			Failures:  DefaultBreakerFailureThreshold,
			OpenUntil: farFuture,
		}, 30*24*time.Hour)

		// First observation clamps to t+1h and opens the breaker.
		f.expect(t, ReasonBreakerOpen, false)
		if n := f.logs.count(slog.LevelWarn, "far-future open_until"); n != 1 {
			t.Errorf("clamp warning count = %d, want 1: %s", n, f.logs)
		}
		if n := f.logs.count(slog.LevelWarn, "circuit breaker is open"); n != 1 {
			t.Errorf("open warning count = %d, want 1: %s", n, f.logs)
		}

		// Repeated reads at t+30m and t+59m must NOT slide the deadline forward.
		clock.Advance(30 * time.Minute)
		f.expect(t, ReasonBreakerOpen, false)
		f.expect(t, ReasonBreakerOpen, false)

		clock.Advance(29 * time.Minute)
		f.expect(t, ReasonBreakerOpen, false)

		clock.Advance(59 * time.Second)
		f.expect(t, ReasonBreakerOpen, false)

		if n := f.logs.count(slog.LevelWarn, "far-future open_until"); n != 1 {
			t.Errorf("repeated reads of same corrupt entry logged %d clamp warnings, want 1", n)
		}
		if n := f.logs.count(slog.LevelWarn, "circuit breaker is open"); n != 1 {
			t.Errorf("repeated reads of same corrupt entry logged %d open warnings, want 1", n)
		}

		// Right at t+1h, a single half-open probe is allowed while concurrent calls fail open.
		arrived, release := make(chan struct{}, 1), make(chan struct{})
		f.server.respond(func(w http.ResponseWriter, r *http.Request) {
			arrived <- struct{}{}
			<-release
			allow(w, r)
		})
		clock.Advance(time.Second)

		probe := make(chan Decision, 1)
		go func() { probe <- f.evaluate() }()
		<-arrived
		f.expect(t, ReasonBreakerOpen, false)
		close(release)
		if d := <-probe; d.FailOpen {
			t.Fatalf("probe failed open: %+v", d)
		}
		if n := f.logs.count(slog.LevelInfo, "circuit breaker closed"); n != 1 {
			t.Errorf("recovery log count = %d, want 1: %s", n, f.logs)
		}

		// ClearFailures leaves the corrupt OpenUntil in the shared store; the
		// breaker must remain closed rather than re-clamping for another hour.
		f.server.respond(allow)
		f.expect(t, "", true)
		clock.Advance(time.Minute)
		f.expect(t, "", true)
	})

	t.Run("failed probe after clamped expiry reopens for local open duration", func(t *testing.T) {
		clock := newFakeClock()
		store := &sharedStore{memoryBreakerStore: newMemoryBreakerStore(clock)}
		f := newFixture(t, fail, nil, WithBreakerStore(store), WithClock(clock))
		f.clock = clock

		key := f.breakers[routeEvaluate].key
		_ = store.Open(context.Background(), key, BreakerState{
			Failures:  DefaultBreakerFailureThreshold,
			OpenUntil: clock.Now().Add(30 * 24 * time.Hour),
		}, 30*24*time.Hour)

		f.expect(t, ReasonBreakerOpen, false)
		clock.Advance(maxRemoteOpenDuration)
		// Probe reaches the still-failing server and re-opens for DefaultBreakerOpenDuration.
		f.expect(t, "http_503", true)
		f.expect(t, ReasonBreakerOpen, false)

		clock.Advance(DefaultBreakerOpenDuration - time.Second)
		f.expect(t, ReasonBreakerOpen, false)

		f.server.respond(allow)
		clock.Advance(time.Second)
		f.expect(t, "", true)
		f.expect(t, "", true)
	})

	t.Run("clamps +2h to 1h even after raw timestamp enters 1h window", func(t *testing.T) {
		clock := newFakeClock()
		store := &sharedStore{memoryBreakerStore: newMemoryBreakerStore(clock)}
		f := newFixture(t, allow, nil, WithBreakerStore(store), WithClock(clock))
		f.clock = clock

		key := f.breakers[routeEvaluate].key
		_ = store.Open(context.Background(), key, BreakerState{
			Failures:  DefaultBreakerFailureThreshold,
			OpenUntil: clock.Now().Add(2 * time.Hour),
		}, 2*time.Hour)

		f.expect(t, ReasonBreakerOpen, false)
		clock.Advance(59 * time.Minute)
		f.expect(t, ReasonBreakerOpen, false)

		// At t+1h, t+2h is now within now+1h, but the cached clamped deadline must still apply.
		clock.Advance(time.Minute)
		f.expect(t, "", true)
		f.expect(t, "", true)
	})

	t.Run("fresh valid OpenUntil or cleared entry resets clamp cache", func(t *testing.T) {
		clock := newFakeClock()
		store := newMutableSharedStore()
		f := newFixture(t, allow, nil, WithBreakerStore(store), WithClock(clock))
		f.clock = clock

		key := f.breakers[routeEvaluate].key
		corrupt := clock.Now().Add(30 * 24 * time.Hour)
		store.set(key, BreakerState{Failures: DefaultBreakerFailureThreshold, OpenUntil: corrupt})
		f.expect(t, ReasonBreakerOpen, false)

		// Store now returns a fresh valid OpenUntil (15s from now); cache clears.
		clock.Advance(5 * time.Minute)
		store.set(key, BreakerState{
			Failures:  DefaultBreakerFailureThreshold,
			OpenUntil: clock.Now().Add(15 * time.Second),
		})
		f.expect(t, ReasonBreakerOpen, false)
		clock.Advance(15 * time.Second)
		f.expect(t, "", true)

		// Re-inject corrupt timestamp, then clear/expire the key completely.
		store.set(key, BreakerState{Failures: DefaultBreakerFailureThreshold, OpenUntil: corrupt})
		f.expect(t, ReasonBreakerOpen, false)
		store.delete(key)
		f.expect(t, "", true)

		// Observing the same corrupt value again after cache clear starts a fresh 1h clamp.
		clock.Advance(10 * time.Minute)
		store.set(key, BreakerState{Failures: DefaultBreakerFailureThreshold, OpenUntil: corrupt})
		f.expect(t, ReasonBreakerOpen, false)
		clock.Advance(59 * time.Minute)
		f.expect(t, ReasonBreakerOpen, false)
		clock.Advance(time.Minute)
		f.expect(t, "", true)
	})

	t.Run("different corrupt OpenUntil replaces cached deadline", func(t *testing.T) {
		clock := newFakeClock()
		store := newMutableSharedStore()
		f := newFixture(t, allow, nil, WithBreakerStore(store), WithClock(clock))
		f.clock = clock

		key := f.breakers[routeEvaluate].key
		store.set(key, BreakerState{
			Failures:  DefaultBreakerFailureThreshold,
			OpenUntil: clock.Now().Add(30 * 24 * time.Hour),
		})
		f.expect(t, ReasonBreakerOpen, false)

		clock.Advance(10 * time.Minute)
		store.set(key, BreakerState{
			Failures:  DefaultBreakerFailureThreshold,
			OpenUntil: clock.Now().Add(60 * 24 * time.Hour),
		})
		f.expect(t, ReasonBreakerOpen, false)

		clock.Advance(50 * time.Minute) // t+1h: first clamp would have expired, second has 10m left
		f.expect(t, ReasonBreakerOpen, false)
		clock.Advance(10 * time.Minute) // t+1h10m: second clamp expires
		f.expect(t, "", true)
		f.expect(t, "", true)
	})

	t.Run("extreme future year overflowing UnixNano clamps safely", func(t *testing.T) {
		clock := newFakeClock()
		store := newMutableSharedStore()
		f := newFixture(t, allow, nil, WithBreakerStore(store), WithClock(clock))
		f.clock = clock

		key := f.breakers[routeEvaluate].key
		store.set(key, BreakerState{
			Failures:  DefaultBreakerFailureThreshold,
			OpenUntil: time.Date(50000, 1, 1, 0, 0, 0, 0, time.UTC),
		})
		f.expect(t, ReasonBreakerOpen, false)
		clock.Advance(30 * time.Minute)
		f.expect(t, ReasonBreakerOpen, false)
		clock.Advance(30 * time.Minute)
		f.expect(t, "", true)
		f.expect(t, "", true)
	})

	t.Run("legitimate 1h OpenUntil is not clamped", func(t *testing.T) {
		clock := newFakeClock()
		store := newMutableSharedStore()
		f := newFixture(t, allow, nil, WithBreakerStore(store), WithClock(clock))
		f.clock = clock

		key := f.breakers[routeEvaluate].key
		store.set(key, BreakerState{
			Failures:  DefaultBreakerFailureThreshold,
			OpenUntil: clock.Now().Add(maxRemoteOpenDuration),
		})
		f.expect(t, ReasonBreakerOpen, false)
		if n := f.logs.count(slog.LevelWarn, "far-future open_until"); n != 0 {
			t.Errorf("valid 1h OpenUntil should not trigger clamp warning, got %d", n)
		}
		clock.Advance(maxRemoteOpenDuration)
		f.expect(t, "", true)
	})

	t.Run("isolates routes and handles concurrent reads safely", func(t *testing.T) {
		clock := newFakeClock()
		store := newMutableSharedStore()
		f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/evaluate":
				allow(w, r)
			case "/v1/events":
				reply(202, acceptedBody)(w, r)
			default:
				reply(200, `{"ip":"`+testIP+`"}`)(w, r)
			}
		}, nil, WithBreakerStore(store), WithClock(clock))
		f.clock = clock

		store.set(f.breakers[routeEvaluate].key, BreakerState{
			Failures:  DefaultBreakerFailureThreshold,
			OpenUntil: clock.Now().Add(30 * 24 * time.Hour),
		})

		f.expect(t, ReasonBreakerOpen, false)
		if r := f.RecordOTPVerify(context.Background(), testDecisionID); !r.Accepted {
			t.Fatalf("events route must stay healthy: %+v", r)
		}
		if _, err := f.NetIntel(context.Background(), testIP); err != nil {
			t.Fatalf("netintel route must stay healthy: %v", err)
		}

		var wg sync.WaitGroup
		for worker := range 16 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := range 30 {
					if worker == 0 && i%10 == 0 {
						clock.Advance(30 * time.Minute)
					}
					if d := f.evaluate(); !d.Allowed() {
						t.Errorf("decision = %+v", d)
					}
				}
			}()
		}
		wg.Wait()
		clock.Advance(maxRemoteOpenDuration)
		f.expect(t, "", true)
	})
}

func TestBreakerInFlightSuccessWhileOpenDoesNotClearFailures(t *testing.T) {
	// closeOnce ensures blocked handlers are always released on early test failure
	// so httptest.Server.Close never hangs.
	newGate := func(t *testing.T) (chan struct{}, func()) {
		t.Helper()
		ch := make(chan struct{})
		var once sync.Once
		release := func() { once.Do(func() { close(ch) }) }
		t.Cleanup(release)
		return ch, release
	}

	t.Run("regular in-flight 200 while open keeps breaker half-open after expiry", func(t *testing.T) {
		clock := newFakeClock()
		store := &sharedStore{memoryBreakerStore: newMemoryBreakerStore(clock)}
		f := newFixture(t, fail, func(c *Config) {
			c.BreakerFailureThreshold = 3
		}, WithBreakerStore(store), WithClock(clock))
		f.clock = clock

		arrived := make(chan struct{}, 1)
		release, closeRelease := newGate(t)
		f.server.respond(func(w http.ResponseWriter, r *http.Request) {
			select {
			case arrived <- struct{}{}:
			default:
			}
			select {
			case <-release:
				allow(w, r)
			case <-r.Context().Done():
			}
		})
		inFlight := make(chan Decision, 1)
		go func() { inFlight <- f.evaluate() }()
		<-arrived

		// Threshold consecutive failures open the breaker while inFlight is still running.
		f.server.respond(fail)
		for range 3 {
			f.expect(t, "http_503", true)
		}
		f.expect(t, ReasonBreakerOpen, false)
		clearsBefore := store.clears.Load()

		// The in-flight 200 arrives while the breaker is open: it must not clear failures.
		closeRelease()
		if d := <-inFlight; d.FailOpen {
			t.Fatalf("in-flight call failed open: %+v", d)
		}
		if got := store.clears.Load(); got != clearsBefore {
			t.Errorf("shared store ClearFailures called %d times while open, want 0", got-clearsBefore)
		}
		f.expect(t, ReasonBreakerOpen, false)

		// When openUntil expires, the breaker must be half-open (only 1 probe allowed).
		probeArrived := make(chan struct{}, 1)
		probeRelease, closeProbeRelease := newGate(t)
		f.server.respond(func(w http.ResponseWriter, r *http.Request) {
			select {
			case probeArrived <- struct{}{}:
			default:
			}
			select {
			case <-probeRelease:
				fail(w, r)
			case <-r.Context().Done():
			}
		})
		clock.Advance(DefaultBreakerOpenDuration)

		probe := make(chan Decision, 1)
		go func() { probe <- f.evaluate() }()
		<-probeArrived
		for range 5 {
			f.expect(t, ReasonBreakerOpen, false)
		}

		// A failing probe immediately re-opens the breaker rather than needing threshold failures.
		closeProbeRelease()
		if d := <-probe; d.FailOpenReason != "http_503" {
			t.Fatalf("probe decision = %+v, want http_503", d)
		}
		f.expect(t, ReasonBreakerOpen, false)

		// After the next open window, a healthy probe closes the breaker cleanly.
		f.server.respond(allow)
		clock.Advance(DefaultBreakerOpenDuration)
		f.expect(t, "", true)
		f.expect(t, "", true)
	})

	t.Run("half-open probe in flight while concurrent 429 re-opens breaker", func(t *testing.T) {
		clock := newFakeClock()
		store := &sharedStore{memoryBreakerStore: newMemoryBreakerStore(clock)}
		f := newFixture(t, fail, func(c *Config) {
			c.BreakerFailureThreshold = 3
		}, WithBreakerStore(store), WithClock(clock))
		f.clock = clock

		// Start a regular request while closed; it will later return 429 with Retry-After: 25.
		rateLimitArrived := make(chan struct{}, 1)
		rateLimitRelease, closeRateLimitRelease := newGate(t)
		f.server.respond(func(w http.ResponseWriter, r *http.Request) {
			select {
			case rateLimitArrived <- struct{}{}:
			default:
			}
			select {
			case <-rateLimitRelease:
				reply(429, ``, "Retry-After", "25")(w, r)
			case <-r.Context().Done():
			}
		})
		inFlight429 := make(chan Decision, 1)
		go func() { inFlight429 <- f.evaluate() }()
		<-rateLimitArrived

		// Open the breaker with 3 consecutive 503s.
		f.server.respond(fail)
		for range 3 {
			f.expect(t, "http_503", true)
		}
		f.expect(t, ReasonBreakerOpen, false)

		// Advance past the initial open window and start a half-open probe.
		probeArrived := make(chan struct{}, 1)
		probeRelease, closeProbeRelease := newGate(t)
		f.server.respond(func(w http.ResponseWriter, r *http.Request) {
			select {
			case probeArrived <- struct{}{}:
			default:
			}
			select {
			case <-probeRelease:
				allow(w, r)
			case <-r.Context().Done():
			}
		})
		clock.Advance(DefaultBreakerOpenDuration)

		probe := make(chan Decision, 1)
		go func() { probe <- f.evaluate() }()
		<-probeArrived

		// Concurrent 429 arrives and re-opens the breaker for 25s while the probe is still in flight.
		closeRateLimitRelease()
		if d := <-inFlight429; d.FailOpenReason != ReasonRateLimited {
			t.Fatalf("429 decision = %+v, want rate_limited", d)
		}
		clearsBefore := store.clears.Load()

		// Now the half-open probe finishes with 200 OK: it must NOT clear failures or log recovery.
		closeProbeRelease()
		if d := <-probe; d.FailOpen {
			t.Fatalf("probe decision = %+v, want allow", d)
		}
		if got := store.clears.Load(); got != clearsBefore {
			t.Errorf("shared store ClearFailures called %d times while open, want 0", got-clearsBefore)
		}
		if n := f.logs.count(slog.LevelInfo, "circuit breaker closed"); n != 0 {
			t.Errorf("recovery logged prematurely while open: %s", f.logs)
		}

		// Breaker must remain open for the entire 25s Retry-After window.
		f.expect(t, ReasonBreakerOpen, false)
		clock.Advance(25*time.Second - time.Millisecond)
		f.expect(t, ReasonBreakerOpen, false)

		// Once Retry-After expires, exactly one half-open probe is admitted.
		nextProbeArrived := make(chan struct{}, 1)
		nextProbeRelease, closeNextProbeRelease := newGate(t)
		f.server.respond(func(w http.ResponseWriter, r *http.Request) {
			select {
			case nextProbeArrived <- struct{}{}:
			default:
			}
			select {
			case <-nextProbeRelease:
				allow(w, r)
			case <-r.Context().Done():
			}
		})
		clock.Advance(time.Millisecond)

		nextProbe := make(chan Decision, 1)
		go func() { nextProbe <- f.evaluate() }()
		<-nextProbeArrived
		for range 5 {
			f.expect(t, ReasonBreakerOpen, false)
		}

		closeNextProbeRelease()
		if d := <-nextProbe; d.FailOpen {
			t.Fatalf("post-Retry-After probe failed open: %+v", d)
		}
		if n := f.logs.count(slog.LevelInfo, "circuit breaker closed"); n != 1 {
			t.Errorf("recovery log count = %d, want 1: %s", n, f.logs)
		}

		f.server.respond(allow)
		f.expect(t, "", true)
	})

	t.Run("half-open probe in flight while peer process re-opens shared breaker", func(t *testing.T) {
		clock := newFakeClock()
		store := &sharedStore{memoryBreakerStore: newMemoryBreakerStore(clock)}
		server := newStubServer(t, fail)
		newPeer := func() *fixture {
			cfg := testConfig(server.URL)
			cfg.EvalTimeout = 5 * time.Second
			cfg.BreakerFailureThreshold = 3
			logs := &logBuffer{}
			c, err := New(cfg, WithBreakerStore(store), WithClock(clock), WithLogger(logs.logger()))
			if err != nil {
				t.Fatal(err)
			}
			return &fixture{Client: c, server: server, logs: logs, clock: clock}
		}
		peerA, peerB := newPeer(), newPeer()

		// Open the shared breaker via peer A.
		for range 3 {
			peerA.expect(t, "http_503", true)
		}
		peerA.expect(t, ReasonBreakerOpen, false)

		// Advance past the initial open window and start a half-open probe on peer A.
		probeArrived := make(chan struct{}, 1)
		probeRelease, closeProbeRelease := newGate(t)
		server.respond(func(w http.ResponseWriter, r *http.Request) {
			select {
			case probeArrived <- struct{}{}:
			default:
			}
			select {
			case <-probeRelease:
				allow(w, r)
			case <-r.Context().Done():
			}
		})
		clock.Advance(DefaultBreakerOpenDuration)

		probe := make(chan Decision, 1)
		go func() { probe <- peerA.evaluate() }()
		<-probeArrived

		// Peer B hits 429 Retry-After: 30 and re-opens the shared breaker while peer A's probe is in flight.
		server.respond(reply(429, ``, "Retry-After", "30"))
		peerB.expect(t, ReasonRateLimited, true)
		clearsBefore := store.clears.Load()

		// Peer A's stale probe returns 200: it must NOT clear shared failures or log recovery.
		closeProbeRelease()
		if d := <-probe; d.FailOpen {
			t.Fatalf("peer A probe failed open: %+v", d)
		}
		if got := store.clears.Load(); got != clearsBefore {
			t.Errorf("shared store ClearFailures called %d times while peer-opened, want 0", got-clearsBefore)
		}
		if n := peerA.logs.count(slog.LevelInfo, "circuit breaker closed"); n != 0 {
			t.Errorf("peer A logged recovery while peer-opened: %s", peerA.logs)
		}

		// Peer A stays open for the entire 30s Retry-After window.
		peerA.expect(t, ReasonBreakerOpen, false)
		clock.Advance(30*time.Second - time.Millisecond)
		peerA.expect(t, ReasonBreakerOpen, false)

		// After Retry-After expires, peer A admits only 1 half-open probe.
		nextProbeArrived := make(chan struct{}, 1)
		nextProbeRelease, closeNextProbeRelease := newGate(t)
		server.respond(func(w http.ResponseWriter, r *http.Request) {
			select {
			case nextProbeArrived <- struct{}{}:
			default:
			}
			select {
			case <-nextProbeRelease:
				allow(w, r)
			case <-r.Context().Done():
			}
		})
		clock.Advance(time.Millisecond)

		nextProbe := make(chan Decision, 1)
		go func() { nextProbe <- peerA.evaluate() }()
		<-nextProbeArrived
		for range 5 {
			peerA.expect(t, ReasonBreakerOpen, false)
		}

		closeNextProbeRelease()
		if d := <-nextProbe; d.FailOpen {
			t.Fatalf("peer A post-Retry-After probe failed open: %+v", d)
		}
		if n := peerA.logs.count(slog.LevelInfo, "circuit breaker closed"); n != 1 {
			t.Errorf("peer A recovery log count = %d, want 1: %s", n, peerA.logs)
		}

		server.respond(allow)
		peerA.expect(t, "", true)
	})
}
