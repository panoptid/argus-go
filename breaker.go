package argus

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// breakerFailureWindow is how long after the last failure a store must
	// remember the count.
	breakerFailureWindow = time.Minute
	// breakerStoreTimeout bounds each operation of a shared store. A call waits
	// for it at most this long, and at most a quarter of its own timeout.
	breakerStoreTimeout = 50 * time.Millisecond
	// breakerStoreCooldown is how long a shared store that failed is left alone.
	// Meanwhile every process relies on its own in-process breaker.
	breakerStoreCooldown = 5 * time.Second
	// maxAbandonedStoreOps bounds the store operations that ignored their
	// deadline and are still running. Beyond it the store is not used at all.
	maxAbandonedStoreOps = 8
	// maxRetryAfter is the upper bound of Config.BreakerMaxRetryAfter.
	maxRetryAfter = 5 * time.Minute
	// maxRemoteOpenDuration is the longest open period accepted from a shared
	// store, matching the upper bound of Config.BreakerOpenDuration. A corrupt
	// far-future OpenUntil is clamped to this ceiling on first observation.
	maxRemoteOpenDuration = time.Hour
)

// Routes with a circuit breaker of their own. An outage of one route must not be
// hidden by the health of another.
const (
	routeEvaluate = "evaluate"
	routeEvents   = "events"
	routeNetIntel = "netintel"
)

var (
	errStoreSkipped = errors.New("breaker store is cooling down after a failure")
	errStoreTimeout = errors.New("breaker store operation did not return in time")
	errStoreAborted = errors.New("breaker store operation did not return")
)

// BreakerState is what a [BreakerStore] keeps for one key.
type BreakerState struct {
	// Failures counts consecutive failures.
	Failures int
	// OpenUntil is the end of the current or the last open period. It is zero
	// when the breaker never opened. Values more than one hour in the future are
	// clamped locally so a corrupt store entry cannot disable calls indefinitely.
	OpenUntil time.Time
}

// BreakerStore keeps circuit breaker state. Implement it on top of Redis or
// Valkey to share one breaker between processes; a hash per key with HMGET,
// HINCRBY, HSET and HDEL plus PEXPIRE is enough. The client uses one key per
// endpoint, credential and route (evaluate, events and netintel).
//
// Implementations must be safe for concurrent use and should honour ctx, which
// allows each operation at most 50ms. The client never waits longer than that, nor
// longer than a quarter of the call's own timeout: an operation that has not
// returned by then is abandoned and keeps running in the background. An operation
// that fails, panics or does not return within 50ms makes the client leave the
// store alone for five seconds, and so does a store with eight abandoned operations
// still running. Every process keeps its own breaker in memory as well, so a store
// that is down costs only the sharing.
type BreakerStore interface {
	// Load returns the state stored under key, or the zero BreakerState.
	Load(ctx context.Context, key string) (BreakerState, error)
	// AddFailure atomically increments Failures, returns the new count and keeps
	// the state for at least ttl. It must never shorten the time to live of the
	// state, which may hold an open period that lasts longer than ttl.
	AddFailure(ctx context.Context, key string, ttl time.Duration) (int, error)
	// ClearFailures sets Failures to zero and leaves OpenUntil unchanged.
	ClearFailures(ctx context.Context, key string) error
	// Open stores state and keeps it for at least ttl. A stored OpenUntil that is
	// later than state.OpenUntil must win, so that a short open period never cuts
	// a longer one short.
	Open(ctx context.Context, key string, state BreakerState, ttl time.Duration) error
}

// memoryBreakerStore is the in-process state of every breaker. State lives as
// long as the process.
type memoryBreakerStore struct {
	clock Clock

	mu      sync.Mutex
	entries map[string]memoryBreakerEntry
}

type memoryBreakerEntry struct {
	state   BreakerState
	expires time.Time
}

func newMemoryBreakerStore(clock Clock) *memoryBreakerStore {
	return &memoryBreakerStore{clock: clock, entries: make(map[string]memoryBreakerEntry, 4)}
}

// locked runs update on the unexpired state of key and stores the result for at
// least ttl. A zero ttl keeps the current expiry. It returns the state before
// and after the update.
func (s *memoryBreakerStore) locked(key string, ttl time.Duration, update func(*BreakerState)) (before, after BreakerState) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.clock.Now()
	entry := s.entries[key]
	if !now.Before(entry.expires) {
		entry = memoryBreakerEntry{}
	}
	before = entry.state
	if update != nil {
		update(&entry.state)
		if expires := now.Add(ttl); expires.After(entry.expires) {
			entry.expires = expires
		}
		s.entries[key] = entry
	}
	return before, entry.state
}

func (s *memoryBreakerStore) Load(_ context.Context, key string) (BreakerState, error) {
	state, _ := s.locked(key, 0, nil)
	return state, nil
}

func (s *memoryBreakerStore) AddFailure(_ context.Context, key string, ttl time.Duration) (int, error) {
	_, state := s.locked(key, ttl, func(state *BreakerState) { state.Failures++ })
	return state.Failures, nil
}

func (s *memoryBreakerStore) ClearFailures(_ context.Context, key string) error {
	s.locked(key, 0, func(state *BreakerState) { state.Failures = 0 })
	return nil
}

// clearFailuresIfClosed zeroes Failures unless the breaker is currently open,
// reporting whether the failures were cleared.
func (s *memoryBreakerStore) clearFailuresIfClosed(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.clock.Now()
	entry := s.entries[key]
	if !now.Before(entry.expires) {
		return true
	}
	if now.Before(entry.state.OpenUntil) {
		return false
	}
	entry.state.Failures = 0
	s.entries[key] = entry
	return true
}

func (s *memoryBreakerStore) Open(_ context.Context, key string, next BreakerState, ttl time.Duration) error {
	s.open(key, next, ttl)
	return nil
}

// open is Open that also reports whether the breaker was closed before.
func (s *memoryBreakerStore) open(key string, next BreakerState, ttl time.Duration) (wasOpen bool) {
	before, _ := s.locked(key, ttl, func(state *BreakerState) {
		state.Failures = next.Failures
		if next.OpenUntil.After(state.OpenUntil) {
			state.OpenUntil = next.OpenUntil
		}
	})
	return s.clock.Now().Before(before.OpenUntil)
}

// breaker is a fail-open circuit breaker for one route.
//
//	closed     every call goes through; consecutive failures are counted
//	open       OpenUntil is in the future: no call goes through
//	half-open  OpenUntil has passed but Failures is still at the threshold: one
//	           call per process probes the endpoint while the others keep failing
//	           open; its success closes the breaker, its failure opens it again
//
// The state of this process is always kept in memory. With a shared store the
// state seen by the other processes is merged in: the breaker is open when either
// says so.
type breaker struct {
	route     string
	key       string
	local     *memoryBreakerStore
	shared    *sharedBreakerStore // nil without WithBreakerStore
	threshold int
	// misconfigured is the number of consecutive 401, 403 or 404 responses
	// that opens the breaker.
	misconfigured int
	openFor       time.Duration
	clock         Clock
	log           *logger

	// probing is true while this process has a half-open probe in flight.
	probing atomic.Bool
	// dirty is true when this process knows of failures not yet cleared. It saves
	// a store round trip on every success.
	dirty atomic.Bool
	// announced is the OpenUntil of the last open period reported at warning
	// level, so that skipped calls do not flood the log.
	announced atomic.Int64

	// clampMu guards clampedRaw and clampedUntil, which cache the local ceiling
	// for a corrupt far-future OpenUntil read from the shared store so repeated
	// reads of the same entry do not slide the open window forward.
	clampMu      sync.Mutex
	clampedRaw   time.Time
	clampedUntil time.Time
}

func newBreaker(route string, cfg Config, local *memoryBreakerStore, shared *sharedBreakerStore, clock Clock, log *logger) *breaker {
	return &breaker{
		route:         route,
		key:           breakerKey(cfg.BaseURL, cfg.APIKey, route),
		local:         local,
		shared:        shared,
		threshold:     cfg.BreakerFailureThreshold,
		misconfigured: cfg.BreakerMisconfigurationThreshold,
		openFor:       cfg.BreakerOpenDuration,
		clock:         clock,
		log:           log,
	}
}

// breakerKey namespaces state by endpoint, credential and route: staging and
// production, two API keys or two routes must not trip each other in a shared
// store.
func breakerKey(baseURL, apiKey, route string) string {
	sum := sha256.Sum256([]byte(baseURL + "\n" + apiKey))
	return "argus:breaker:" + hex.EncodeToString(sum[:12]) + ":" + route
}

// rejectionsKey counts 401, 403 and 404 responses, in process memory only.
func (b *breaker) rejectionsKey() string { return b.key + ":rejected" }

// permit is the admission of one call. Exactly one of its outcome methods should
// be called, then release.
type permit struct {
	b     *breaker
	probe bool
	// wait bounds each wait for the shared store.
	wait time.Duration
}

// admit reports whether a call may go through. ctx bounds the whole call; a
// shared store is waited for at most wait.
func (b *breaker) admit(ctx context.Context, wait time.Duration) (permit, bool) {
	now := b.clock.Now()
	state, _ := b.local.Load(ctx, b.key)
	if b.shared != nil && !now.Before(state.OpenUntil) {
		var remote BreakerState
		if b.shared.run(ctx, wait, func(ctx context.Context) (err error) {
			remote, err = b.shared.store.Load(ctx, b.key)
			return err
		}) == nil {
			remoteOpenUntil := b.clampRemoteOpenUntil(ctx, now, remote.OpenUntil)
			state.Failures = max(state.Failures, remote.Failures)
			if remoteOpenUntil.After(state.OpenUntil) {
				state.OpenUntil = remoteOpenUntil
			}
		}
	}

	if now.Before(state.OpenUntil) {
		b.announceSkips(ctx, state.OpenUntil)
		return permit{}, false
	}
	if state.Failures < b.threshold {
		if state.Failures > 0 {
			b.dirty.Store(true)
		}
		return permit{b: b, wait: wait}, true
	}
	if !b.probing.CompareAndSwap(false, true) {
		return permit{}, false
	}
	return permit{b: b, probe: true, wait: wait}, true
}

// clampRemoteOpenUntil bounds an OpenUntil timestamp read from a shared store
// to maxRemoteOpenDuration from now. When a corrupt far-future timestamp is
// first observed, its clamped deadline is cached against the raw value so
// subsequent reads of the same corrupt entry do not slide the open window
// forward. Observing a different, in-range value (including zero) clears the
// cache.
func (b *breaker) clampRemoteOpenUntil(ctx context.Context, now, remoteOpenUntil time.Time) time.Time {
	maxUntil := now.Add(maxRemoteOpenDuration)

	b.clampMu.Lock()
	if !b.clampedRaw.IsZero() {
		if remoteOpenUntil.Equal(b.clampedRaw) {
			clamped := b.clampedUntil
			b.clampMu.Unlock()
			return clamped
		}
		if !remoteOpenUntil.After(maxUntil) {
			b.clampedRaw = time.Time{}
			b.clampedUntil = time.Time{}
			b.clampMu.Unlock()
			return remoteOpenUntil
		}
	} else if !remoteOpenUntil.After(maxUntil) {
		b.clampMu.Unlock()
		return remoteOpenUntil
	}
	b.clampedRaw = remoteOpenUntil.Round(0)
	b.clampedUntil = maxUntil
	b.clampMu.Unlock()

	b.log.log(ctx, slog.LevelWarn, "argus: shared breaker store returned a far-future open_until, clamping",
		slog.String("op", b.route),
		slog.Duration("max_open_for", maxRemoteOpenDuration),
		slog.Time("open_until", maxUntil))
	return maxUntil
}

// closed reports whether this process sees the breaker closed, without asking a
// shared store.
func (b *breaker) closed() bool {
	state, _ := b.local.Load(context.Background(), b.key)
	return state.Failures < b.threshold && !b.clock.Now().Before(state.OpenUntil)
}

// succeeded records that the endpoint is healthy.
func (p permit) succeeded(ctx context.Context) {
	b := p.b
	// An in-flight call (including a half-open probe) that finishes after
	// another call has already opened the breaker must not clear the failure
	// streak or announce recovery while the open window is active.
	if st, _ := b.local.Load(ctx, b.key); b.clock.Now().Before(st.OpenUntil) {
		return
	}
	if !p.probe && !b.dirty.Load() {
		return
	}
	if b.openedByPeer(ctx, p.wait) {
		b.dirty.Store(true)
		return
	}
	if p.probe || b.dirty.Swap(false) {
		if !b.local.clearFailuresIfClosed(b.key) {
			b.dirty.Store(true)
			return
		}
		_ = b.local.ClearFailures(ctx, b.rejectionsKey())
		if b.shared != nil {
			_ = b.shared.run(ctx, p.wait, func(ctx context.Context) error {
				return b.shared.store.ClearFailures(ctx, b.key)
			})
		}
	}
	if p.probe {
		b.log.log(ctx, slog.LevelInfo, "argus: circuit breaker closed, the endpoint has recovered", slog.String("op", b.route))
	}
}

// failed records a transport error or a 5xx response.
func (p permit) failed(ctx context.Context) {
	b := p.b
	b.dirty.Store(true)
	if p.probe {
		// A failed probe opens the breaker again at once.
		p.open(ctx, b.openFor, b.threshold)
		return
	}

	since := b.clock.Now()
	// Above the threshold the breaker is open already: this call was in flight.
	if failures, _ := b.local.AddFailure(ctx, b.key, breakerFailureWindow); failures == b.threshold {
		b.openLocally(ctx, since, b.openFor, failures)
	}
	if b.shared == nil {
		return
	}
	_ = b.shared.run(ctx, p.wait, func(ctx context.Context) error {
		failures, err := b.shared.store.AddFailure(ctx, b.key, breakerFailureWindow)
		if err != nil || failures != b.threshold || ctx.Err() != nil {
			return err
		}
		// The failures of all processes together reached the threshold.
		b.openLocally(ctx, since, b.openFor, failures)
		state := BreakerState{Failures: b.threshold, OpenUntil: since.Add(b.openFor)}
		return b.shared.store.Open(ctx, b.key, state, b.openFor+breakerFailureWindow)
	})
}

// rejected records a 401, 403 or 404 response and reports whether it opened the
// breaker: a probe, or the last of Config.BreakerMisconfigurationThreshold
// consecutive ones.
func (p permit) rejected(ctx context.Context) bool {
	b := p.b
	b.dirty.Store(true)
	count, _ := b.local.AddFailure(ctx, b.rejectionsKey(), breakerFailureWindow)
	if !p.probe && count < b.misconfigured {
		return false
	}
	p.open(ctx, b.openFor, 0)
	return true
}

// open opens the breaker for d, whatever the number of failures. A non-zero
// failures value is reported as the cause in the log.
func (p permit) open(ctx context.Context, d time.Duration, failures int) {
	b := p.b
	since := b.clock.Now()
	b.openLocally(ctx, since, d, failures)
	if b.shared != nil {
		state := BreakerState{Failures: b.threshold, OpenUntil: since.Add(d)}
		_ = b.shared.run(ctx, p.wait, func(ctx context.Context) error {
			return b.shared.store.Open(ctx, b.key, state, d+breakerFailureWindow)
		})
	}
	b.dirty.Store(true)
}

// openLocally opens the in-process breaker and reports the transition once.
func (b *breaker) openLocally(ctx context.Context, since time.Time, d time.Duration, failures int) {
	state := BreakerState{Failures: b.threshold, OpenUntil: since.Add(d)}
	if wasOpen := b.local.open(b.key, state, d+breakerFailureWindow); wasOpen || failures == 0 {
		return
	}
	b.log.log(ctx, slog.LevelWarn, "argus: circuit breaker opened, calls fail open without reaching Argus",
		slog.String("op", b.route), slog.Int("consecutive_failures", failures), slog.Duration("open_for", d))
}

// release ends the half-open probe, if the call was one.
func (p permit) release() {
	if p.probe {
		p.b.probing.Store(false)
	}
}

func (b *breaker) announceSkips(ctx context.Context, until time.Time) {
	level := slog.LevelDebug
	if key := until.UnixNano(); b.announced.Swap(key) != key {
		level = slog.LevelWarn
	}
	b.log.log(ctx, level, "argus: circuit breaker is open, failing open",
		slog.String("op", b.route), slog.Time("open_until", until))
}

// sharedBreakerStore runs the operations of a custom [BreakerStore] so that it
// can never hold up a call: each one runs in a goroutine of its own and is
// abandoned when it takes too long. A store that fails is skipped for a while.
type sharedBreakerStore struct {
	store BreakerStore
	clock Clock
	log   *logger

	// downUntil is when a store that failed is tried again, in Unix nanoseconds;
	// zero while it works.
	downUntil atomic.Int64
	// abandoned counts operations that missed their deadline and still run.
	abandoned atomic.Int64
}

// usable reports whether an operation may be sent to the store. After a
// cool-down a single operation tries the store again, the others keep skipping it.
func (s *sharedBreakerStore) usable() bool {
	if s.abandoned.Load() >= maxAbandonedStoreOps {
		return false
	}
	until := s.downUntil.Load()
	if until == 0 {
		return true
	}
	now := s.clock.Now().UnixNano()
	return now >= until && s.downUntil.CompareAndSwap(until, now+int64(breakerStoreCooldown))
}

// run performs operation with a deadline of its own, which does not derive from
// ctx's: recording a timeout must work after ctx has expired. It waits for the
// result until wait has passed or ctx is done; an operation still running then
// goes on in the background and its result is ignored.
func (s *sharedBreakerStore) run(ctx context.Context, wait time.Duration, operation func(context.Context) error) error {
	if !s.usable() {
		return errStoreSkipped
	}
	opCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), breakerStoreTimeout)

	// Whichever comes first settles the operation: its return or its deadline.
	var settled atomic.Bool
	result := make(chan error, 1)
	settle := func(err error) bool {
		if !settled.CompareAndSwap(false, true) {
			return false
		}
		result <- err
		s.report(opCtx, err)
		return true
	}
	deadline := time.AfterFunc(breakerStoreTimeout, func() {
		if settle(errStoreTimeout) {
			s.abandoned.Add(1)
		}
	})
	go func() {
		err := errStoreAborted // kept when operation panics or exits the goroutine
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("%w: %T", ErrPanic, r)
			}
			deadline.Stop()
			cancel()
			if !settle(err) {
				s.abandoned.Add(-1) // it was counted as abandoned
			}
		}()
		err = operation(opCtx)
	}()

	waitCtx, stop := context.WithTimeout(ctx, wait)
	defer stop()
	select {
	case err := <-result:
		return err
	case <-waitCtx.Done():
		return errStoreTimeout
	}
}

// report logs the first failure of a series at warning level and the recovery at
// info level.
func (s *sharedBreakerStore) report(ctx context.Context, err error) {
	if err == nil {
		if s.downUntil.Swap(0) != 0 {
			s.log.log(ctx, slog.LevelInfo, "argus: breaker store works again, circuit breaker state is shared again")
		}
		return
	}
	level := slog.LevelDebug
	if s.downUntil.Swap(s.clock.Now().Add(breakerStoreCooldown).UnixNano()) == 0 {
		level = slog.LevelWarn
	}
	s.log.log(ctx, level, "argus: breaker store failed, circuit breaker state is not shared for a while",
		slog.String("error", s.log.redact(err.Error())), slog.Duration("retry_in", breakerStoreCooldown))
}

// openedByPeer reports whether another process has the breaker open, and mirrors
// that open period into this process.
func (b *breaker) openedByPeer(ctx context.Context, wait time.Duration) bool {
	if b.shared == nil {
		return false
	}
	var remote BreakerState
	if b.shared.run(ctx, wait, func(ctx context.Context) (err error) {
		remote, err = b.shared.store.Load(ctx, b.key)
		return err
	}) != nil {
		return false
	}
	now := b.clock.Now()
	until := b.clampRemoteOpenUntil(ctx, now, remote.OpenUntil)
	if !now.Before(until) {
		return false
	}
	b.local.open(b.key, BreakerState{Failures: b.threshold, OpenUntil: until}, until.Sub(now)+breakerFailureWindow)
	return true
}
