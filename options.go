package argus

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"
)

// Clock supplies the current time. Replace it with [WithClock] to make event
// timestamps and circuit breaker behaviour deterministic in tests.
type Clock interface {
	Now() time.Time
}

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

// safeClock shields the client from a Clock that panics: the system time stands
// in, and the first panic is logged.
type safeClock struct {
	clock    Clock
	log      *logger
	panicked atomic.Bool
}

func (c *safeClock) Now() (now time.Time) {
	defer func() {
		if r := recover(); r != nil {
			if !c.panicked.Swap(true) {
				c.log.log(context.Background(), slog.LevelError, "argus: the Clock panicked, using the system clock instead",
					slog.String("type", fmt.Sprintf("%T", r)))
			}
			now = time.Now()
		}
	}()
	return c.clock.Now()
}

// Option replaces a collaborator of a [Client]. Passing nil to any option keeps
// the default.
type Option func(*options)

type options struct {
	httpClient      *http.Client
	logger          *slog.Logger
	breakerStore    BreakerStore
	phoneNormalizer PhoneNormalizer
	clock           Clock
}

// WithHTTPClient sends requests through a copy of client instead of the built-in
// keep-alive HTTP/2 pool, for example to add tracing middleware or a private CA.
//
// Redirects stay disabled whatever client says, so the API key cannot leak to
// another host. Connection settings, including Config.ConnectTimeout, become the
// responsibility of client's Transport; every other timeout still applies.
func WithHTTPClient(client *http.Client) Option {
	return func(o *options) {
		if client != nil {
			o.httpClient = client
		}
	}
}

// WithLogger sets the destination of warnings and errors. The default is
// slog.Default() at the time of the New call. Records never contain secrets, phone
// numbers, account ids, device ids or response bodies.
func WithLogger(logger *slog.Logger) Option {
	return func(o *options) {
		if logger != nil {
			o.logger = logger
		}
	}
}

// WithBreakerStore shares circuit breaker state through store, typically Redis
// or Valkey. The default keeps it in process memory, which is the right choice
// for a long-lived service.
func WithBreakerStore(store BreakerStore) Option {
	return func(o *options) {
		if store != nil {
			o.breakerStore = store
		}
	}
}

// WithPhoneNormalizer replaces [DefaultPhoneNormalizer], for example with one
// backed by a full numbering-plan library.
func WithPhoneNormalizer(normalizer PhoneNormalizer) Option {
	return func(o *options) {
		if normalizer != nil {
			o.phoneNormalizer = normalizer
		}
	}
}

// WithClock replaces the system clock.
func WithClock(clock Clock) Option {
	return func(o *options) {
		if clock != nil {
			o.clock = clock
		}
	}
}
