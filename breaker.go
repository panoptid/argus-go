package argus

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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
	// breakerStoreTimeout bounds each store operation, so that a slow shared
	// cache cannot use up the time budget of an evaluation.
	breakerStoreTimeout = 50 * time.Millisecond
	// maxRetryAfter caps how long a 429 response may switch protection off.
	maxRetryAfter = 5 * time.Minute
)

// BreakerState is what a [BreakerStore] keeps for one endpoint.
type BreakerState struct {
	// Failures counts consecutive failures.
	Failures int
	// OpenUntil is the end of the current or the last open period. It is zero
	// when the breaker never opened.
	OpenUntil time.Time
}

// BreakerStore keeps circuit breaker state. Implement it on top of Redis or
// Valkey to share one breaker between processes; a hash per key with HMGET,
// HINCRBY, HSET and HDEL plus PEXPIRE is enough.
//
// Implementations must be safe for concurrent use and must honour ctx, which
// allows each operation at most 50ms. An operation that fails or panics never
// affects the caller: a state that cannot be loaded counts as closed.
type BreakerStore interface {
	// Load returns the state stored under key, or the zero BreakerState.
	Load(ctx context.Context, key string) (BreakerState, error)
	// AddFailure atomically increments Failures, returns the new count and keeps
	// the state for at least ttl.
	AddFailure(ctx context.Context, key string, ttl time.Duration) (int, error)
	// ClearFailures sets Failures to zero and leaves OpenUntil unchanged.
	ClearFailures(ctx context.Context, key string) error
	// Open stores state and keeps it for at least ttl. A stored OpenUntil that is
	// later than state.OpenUntil must win, so that a short open period never cuts
	// a longer one short.
	Open(ctx context.Context, key string, state BreakerState, ttl time.Duration) error
}

// memoryBreakerStore is the default store. State lives as long as the process.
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
	return &memoryBreakerStore{clock: clock, entries: make(map[string]memoryBreakerEntry, 1)}
}

// locked runs update on the unexpired state of key and stores the result for at
// least ttl. A zero ttl keeps the current expiry.
func (s *memoryBreakerStore) locked(key string, ttl time.Duration, update func(*BreakerState)) BreakerState {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.clock.Now()
	entry := s.entries[key]
	if !now.Before(entry.expires) {
		entry = memoryBreakerEntry{}
	}
	if update != nil {
		update(&entry.state)
		if expires := now.Add(ttl); expires.After(entry.expires) {
			entry.expires = expires
		}
		s.entries[key] = entry
	}
	return entry.state
}

func (s *memoryBreakerStore) Load(_ context.Context, key string) (BreakerState, error) {
	return s.locked(key, 0, nil), nil
}

func (s *memoryBreakerStore) AddFailure(_ context.Context, key string, ttl time.Duration) (int, error) {
	return s.locked(key, ttl, func(state *BreakerState) { state.Failures++ }).Failures, nil
}

func (s *memoryBreakerStore) ClearFailures(_ context.Context, key string) error {
	s.locked(key, 0, func(state *BreakerState) { state.Failures = 0 })
	return nil
}

func (s *memoryBreakerStore) Open(_ context.Context, key string, next BreakerState, ttl time.Duration) error {
	s.locked(key, ttl, func(state *BreakerState) {
		state.Failures = next.Failures
		if next.OpenUntil.After(state.OpenUntil) {
			state.OpenUntil = next.OpenUntil
		}
	})
	return nil
}

// breaker is a fail-open circuit breaker.
//
//	closed     every call goes through; consecutive failures are counted
//	open       OpenUntil is in the future: no call goes through
//	half-open  OpenUntil has passed but Failures is still at the threshold: one
//	           call per process probes the endpoint while the others keep failing
//	           open; its success closes the breaker, its failure opens it again
type breaker struct {
	store     BreakerStore
	key       string
	threshold int
	openFor   time.Duration
	clock     Clock
	log       *logger

	// probing is true while this process has a half-open probe in flight.
	probing atomic.Bool
	// dirty is true when this process knows of failures not yet cleared. It saves
	// a store round trip on every success.
	dirty atomic.Bool
	// announced is the OpenUntil of the last open period reported at warning
	// level, so that skipped calls do not flood the log.
	announced atomic.Int64
	// storeDown is true while the store keeps failing; only the first failure is
	// reported at warning level.
	storeDown atomic.Bool
}

// breakerKey namespaces state by endpoint and credential: staging and production,
// or two API keys, must not trip each other in a shared store.
func breakerKey(baseURL, apiKey string) string {
	sum := sha256.Sum256([]byte(baseURL + "\n" + apiKey))
	return "argus:breaker:" + hex.EncodeToString(sum[:12])
}

// permit is the admission of one call. Exactly one of its outcome methods should
// be called, then release.
type permit struct {
	b     *breaker
	probe bool
}

// admit reports whether a call may go through.
func (b *breaker) admit(ctx context.Context) (permit, bool) {
	var state BreakerState
	if err := b.do(ctx, func(ctx context.Context) (err error) {
		state, err = b.store.Load(ctx, b.key)
		return err
	}); err != nil {
		return permit{b: b}, true
	}

	if b.clock.Now().Before(state.OpenUntil) {
		b.announceSkips(ctx, state.OpenUntil)
		return permit{}, false
	}
	if state.Failures < b.threshold {
		if state.Failures > 0 {
			b.dirty.Store(true)
		}
		return permit{b: b}, true
	}
	if !b.probing.CompareAndSwap(false, true) {
		return permit{}, false
	}
	return permit{b: b, probe: true}, true
}

// succeeded records that the endpoint is healthy.
func (p permit) succeeded(ctx context.Context) {
	if p.probe || p.b.dirty.Swap(false) {
		_ = p.b.do(ctx, func(ctx context.Context) error {
			return p.b.store.ClearFailures(ctx, p.b.key)
		})
	}
	if p.probe {
		p.b.log.log(ctx, slog.LevelInfo, "argus: circuit breaker closed, the endpoint has recovered")
	}
}

// failed records a transport error or a 5xx response.
func (p permit) failed(ctx context.Context) {
	b := p.b
	b.dirty.Store(true)
	failures := b.threshold // a failed probe opens the breaker again at once
	if !p.probe {
		if err := b.do(ctx, func(ctx context.Context) (err error) {
			failures, err = b.store.AddFailure(ctx, b.key, breakerFailureWindow)
			return err
		}); err != nil {
			return
		}
	}
	// Above the threshold the breaker is open already: this call was in flight.
	if failures == b.threshold {
		p.open(ctx, b.openFor)
		b.log.log(ctx, slog.LevelWarn, "argus: circuit breaker opened, calls fail open without reaching Argus",
			slog.Int("consecutive_failures", failures), slog.Duration("open_for", b.openFor))
	}
}

// open opens the breaker for d, whatever the number of failures.
func (p permit) open(ctx context.Context, d time.Duration) {
	b := p.b
	state := BreakerState{Failures: b.threshold, OpenUntil: b.clock.Now().Add(d)}
	_ = b.do(ctx, func(ctx context.Context) error {
		return b.store.Open(ctx, b.key, state, d+breakerFailureWindow)
	})
	b.dirty.Store(true)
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
	b.log.log(ctx, level, "argus: circuit breaker is open, failing open", slog.Time("open_until", until))
}

// do runs one store operation with its own short deadline. The deadline does not
// derive from ctx's: recording a timeout must work after ctx has expired.
func (b *breaker) do(ctx context.Context, operation func(context.Context) error) (err error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), breakerStoreTimeout)
	defer cancel()
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%w: %T", ErrPanic, r)
		}
		if err == nil {
			b.storeDown.Store(false)
			return
		}
		level := slog.LevelDebug
		if !b.storeDown.Swap(true) {
			level = slog.LevelWarn
		}
		b.log.log(ctx, level, "argus: breaker store failed, circuit breaker state may be lost",
			slog.String("error", b.log.redact(err.Error())))
	}()
	return operation(ctx)
}
